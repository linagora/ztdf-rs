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
