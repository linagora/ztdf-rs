//! How a call runs: in the background, as the promise that its caller holds.
//! The call's own outcome settles the promise, unless the caller's signal
//! aborts first, or the module panics.
//!
//! A panic ends the module's work with a trap, which the host raises out of the
//! task that the panic met, where no caller can catch it: the promise of a call
//! whose work panics would never settle. So the module keeps the list of the
//! calls that are pending, and its panic hook rejects them all.

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::rc::Rc;
use std::sync::Once;
use std::task::Poll;

use js_sys::{Array, Function, Object, Promise, Reflect};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;

use crate::{error, options};

/// What a call comes to: the value that its promise resolves to, or the error
/// that it rejects with.
type Outcome = Result<JsValue, JsValue>;

#[wasm_bindgen]
extern "C" {
    /// `console.error`, where the message of a panic goes for whoever looks.
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(message: &str);
}

thread_local! {
    /// The calls that have not settled, each with the function that rejects its
    /// promise.
    static PENDING: RefCell<Vec<(u64, Function)>> = const { RefCell::new(Vec::new()) };
    static LAST_CALL: Cell<u64> = const { Cell::new(0) };
}

/// A call on the list of the pending ones, until it is dropped.
struct Pending(u64);

impl Pending {
    fn add(reject: Function) -> Self {
        let id = LAST_CALL.with(|last| {
            last.set(last.get() + 1);
            last.get()
        });
        PENDING.with(|pending| pending.borrow_mut().push((id, reject)));
        Self(id)
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        PENDING.with(|pending| pending.borrow_mut().retain(|(id, _)| *id != self.0));
    }
}

/// Rejects every call that is pending, as a panic leaves none to go on.
fn reject_pending(panic: &str) {
    let rejecters = PENDING
        .try_with(|pending| {
            pending
                .try_borrow_mut()
                .map(|mut pending| std::mem::take(&mut *pending))
        })
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let failure = error::panicked(panic);
    for (_, reject) in rejecters {
        let _ = reject.call1(&JsValue::UNDEFINED, &failure);
    }
}

/// Puts the hook in that tells the pending calls, once. What was there goes on
/// to run after it: a test's harness, or the standard library's own.
fn watch_for_panics() {
    static HOOKED: Once = Once::new();
    HOOKED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let message = info.to_string();
            console_error(&message);
            reject_pending(&message);
            previous(info);
        }));
    });
}

/// Calls the method `name` of `target`, as `target.name(...args)` does.
fn call_method(target: &JsValue, name: &str, args: &[&JsValue]) -> Result<JsValue, JsValue> {
    let method: Function = Reflect::get(target, &name.into())?.dyn_into()?;
    let list = Array::new();
    for arg in args {
        list.push(arg);
    }
    method.apply(target, &list)
}

/// The listener that a signal calls when it aborts. The signal drops it when
/// the call settles, so that a signal that outlives the call keeps nothing of
/// it.
struct AbortListener {
    signal: JsValue,
    callback: Closure<dyn FnMut()>,
}

impl AbortListener {
    fn on(signal: JsValue, on_abort: impl FnMut() + 'static) -> Result<Self, JsValue> {
        let callback = Closure::<dyn FnMut()>::new(on_abort);
        let once = Object::new();
        Reflect::set(&once, &"once".into(), &JsValue::TRUE)?;
        call_method(
            &signal,
            "addEventListener",
            &[&"abort".into(), callback.as_ref(), &once],
        )?;
        Ok(Self { signal, callback })
    }
}

impl Drop for AbortListener {
    fn drop(&mut self) {
        // The signal is the caller's, and a failure to take the listener off
        // is not one that the call can do anything about.
        let _ = call_method(
            &self.signal,
            "removeEventListener",
            &[&"abort".into(), self.callback.as_ref()],
        );
    }
}

fn is_aborted(signal: &JsValue) -> bool {
    Reflect::get(signal, &"aborted".into())
        .ok()
        .and_then(|aborted| aborted.as_bool())
        .unwrap_or(false)
}

/// Runs the work of a call, and gives the promise of its outcome.
///
/// `options` are the options that the caller gave the call: the promise rejects
/// at once if its `signal` is not one, or is aborted already, and it rejects
/// as soon as the signal aborts later, whatever the work is waiting for. The
/// work itself stops at its next step.
///
/// Not for callers of the package: it is the way in that the exports have, which
/// a test of the module's reaction to a panic makes use of.
pub fn spawn<F>(options: &JsValue, work: F) -> Promise
where
    F: Future<Output = Outcome> + 'static,
{
    watch_for_panics();
    let signal = if options.is_object() {
        match options::signal(options) {
            Ok(signal) => signal,
            Err(failure) => return Promise::reject(&failure),
        }
    } else {
        None
    };
    if signal.as_ref().is_some_and(is_aborted) {
        return Promise::reject(&error::aborted());
    }

    let mut functions = None;
    let promise = Promise::new(&mut |resolve, reject| functions = Some((resolve, reject)));
    // A promise runs its executor before `new` returns.
    let Some((resolve, reject)) = functions else {
        return promise;
    };

    let pending = Pending::add(reject.clone());
    let aborted = Rc::new(Cell::new(false));
    let listener = signal
        .map(|signal| {
            let aborted = aborted.clone();
            let reject = reject.clone();
            AbortListener::on(signal, move || {
                aborted.set(true);
                let _ = reject.call1(&JsValue::UNDEFINED, &error::aborted());
            })
        })
        .transpose();
    let listener = match listener {
        Ok(listener) => listener,
        Err(failure) => return Promise::reject(&failure),
    };

    spawn_local(async move {
        let mut work = Box::pin(work);
        let outcome = poll_fn(|context| {
            if aborted.get() {
                Poll::Ready(Err(error::aborted()))
            } else {
                work.as_mut().poll(context)
            }
        })
        .await;
        drop(listener);
        drop(pending);
        // The promise may be settled already, by the abort: it keeps the first.
        let _ = match outcome {
            Ok(value) => resolve.call1(&JsValue::UNDEFINED, &value),
            Err(failure) => reject.call1(&JsValue::UNDEFINED, &failure),
        };
    });
    promise
}
