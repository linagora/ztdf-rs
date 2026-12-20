//! Reading the options that the caller gives, and checking them as a caller of
//! TypeScript would have: a value that is not of the type that the typings say
//! is a failure with the code `options`, not a surprise further on.

use js_sys::{Function, Reflect, Symbol, Uint8Array};
use wasm_bindgen::prelude::*;

use crate::error::options;

/// The options object of a call: it must be an object.
pub(crate) fn object(value: &JsValue) -> Result<&JsValue, JsValue> {
    if value.is_object() {
        Ok(value)
    } else {
        Err(options("the options must be an object"))
    }
}

fn get(object: &JsValue, name: &str) -> Result<JsValue, JsValue> {
    Reflect::get(object, &name.into())
}

/// A value that the caller may leave out: `undefined` and `null` are not given.
pub(crate) fn given(object: &JsValue, name: &str) -> Result<Option<JsValue>, JsValue> {
    let value = get(object, name)?;
    Ok((!value.is_undefined() && !value.is_null()).then_some(value))
}

/// The option `name`, which must be a string if it is given.
pub(crate) fn string(object: &JsValue, name: &str) -> Result<Option<String>, JsValue> {
    given(object, name)?
        .map(|value| {
            value
                .as_string()
                .ok_or_else(|| options(&format!("{name} must be a string")))
        })
        .transpose()
}

/// The option `name`, which is required, and must be a string.
pub(crate) fn required_string(object: &JsValue, name: &str) -> Result<String, JsValue> {
    string(object, name)?.ok_or_else(|| options(&format!("{name} is required")))
}

/// The option `name`, which must be an object if it is given.
pub(crate) fn nested(object: &JsValue, name: &str) -> Result<Option<JsValue>, JsValue> {
    given(object, name)?
        .map(|value| {
            if value.is_object() {
                Ok(value)
            } else {
                Err(options(&format!("{name} must be an object")))
            }
        })
        .transpose()
}

/// The option `name`, which must be a whole number of 0 or more if it is
/// given.
pub(crate) fn count(object: &JsValue, name: &str) -> Result<Option<usize>, JsValue> {
    given(object, name)?
        .map(|value| {
            value
                .as_f64()
                .filter(|number| number.fract() == 0.0 && *number >= 0.0)
                .map(|number| number as usize)
                .ok_or_else(|| options(&format!("{name} must be a whole number of 0 or more")))
        })
        .transpose()
}

/// The option `name`, which must be a list of strings if it is given.
pub(crate) fn strings(object: &JsValue, name: &str) -> Result<Option<Vec<String>>, JsValue> {
    given(object, name)?
        .map(|value| {
            if !js_sys::Array::is_array(&value) {
                return Err(options(&format!("{name} must be a list of strings")));
            }
            js_sys::Array::from(&value)
                .iter()
                .map(|item| {
                    item.as_string()
                        .ok_or_else(|| options(&format!("{name} must be a list of strings")))
                })
                .collect()
        })
        .transpose()
}

/// The `fetch` that the call uses: the option's, or the global one, which a
/// window, a worker and Node.js all have.
pub(crate) fn fetch(object: &JsValue) -> Result<Function, JsValue> {
    let function = match given(object, "fetch")? {
        Some(function) => function,
        None => get(&js_sys::global(), "fetch")?,
    };
    function
        .dyn_into::<Function>()
        .map_err(|_| options("there is no fetch: give one in the options"))
}

/// The option `signal`, which must be an `AbortSignal` if it is given: what
/// tells whether it is aborted, and takes listeners, as the signals of any
/// realm do.
pub(crate) fn signal(object: &JsValue) -> Result<Option<JsValue>, JsValue> {
    let Some(signal) = given(object, "signal")? else {
        return Ok(None);
    };
    let is_signal = signal.is_object()
        && get(&signal, "aborted")?.as_bool().is_some()
        && get(&signal, "addEventListener")?.is_function();
    if is_signal {
        Ok(Some(signal))
    } else {
        Err(options("signal must be an AbortSignal"))
    }
}

/// The bytes that the caller hands over, which must be a `Uint8Array`: the
/// type of whatever realm the caller lives in, which `instanceof` could not
/// tell for an array from another window or another context of Node.js.
pub(crate) fn bytes(value: &JsValue, what: &str) -> Result<Uint8Array, JsValue> {
    let tag = if value.is_object() {
        Reflect::get(value, &Symbol::to_string_tag())?
    } else {
        JsValue::UNDEFINED
    };
    if tag.as_string().as_deref() == Some("Uint8Array") {
        Ok(value.clone().unchecked_into())
    } else {
        Err(options(&format!("{what} must be a Uint8Array")))
    }
}
