#![forbid(unsafe_code)]

use std::str::FromStr;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyInt, PyMemoryView, PyType};
use x448decaf::{self as core_x448, decaf448 as core_decaf};

static DECAF448_SECRET_KEY: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DECAF448_PUBLIC_KEY: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DECAF448_TWEAK: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DECAF448_KEY_PAIR: PyOnceLock<Py<PyType>> = PyOnceLock::new();

static DECAF448_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DECAF448_INVALID_SECRET_KEY_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DECAF448_INVALID_PUBLIC_KEY_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DECAF448_INVALID_TWEAK_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DECAF448_INVALID_SCALAR_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DECAF448_INVALID_ELEMENT_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();

static X448DECAF_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();

fn decaf448_secret_key_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_SECRET_KEY.import(py, "decaf448", "SecretKey")
}

fn decaf448_public_key_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_PUBLIC_KEY.import(py, "decaf448", "PublicKey")
}

fn decaf448_tweak_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_TWEAK.import(py, "decaf448", "Tweak")
}

fn decaf448_key_pair_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_KEY_PAIR.import(py, "decaf448", "KeyPair")
}

fn decaf448_error_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_ERROR.import(py, "decaf448", "Decaf448Error")
}

fn decaf448_invalid_seckey_error_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_INVALID_SECRET_KEY_ERROR.import(py, "decaf448", "InvalidSecretKeyError")
}

fn decaf448_invalid_pubkey_error_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_INVALID_PUBLIC_KEY_ERROR.import(py, "decaf448", "InvalidPublicKeyError")
}

fn decaf448_invalid_tweak_error_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_INVALID_TWEAK_ERROR.import(py, "decaf448", "InvalidTweakError")
}

fn decaf448_invalid_scalar_error_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_INVALID_SCALAR_ERROR.import(py, "decaf448", "InvalidScalarError")
}

fn decaf448_invalid_element_error_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    DECAF448_INVALID_ELEMENT_ERROR.import(py, "decaf448", "InvalidElementError")
}

fn x448_error_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    X448DECAF_ERROR
        .get_or_try_init(py, || -> PyResult<Py<PyType>> {
            let base = decaf448_error_type(py)?;
            let dict = PyDict::new(py);
            dict.set_item("__module__", "x448decaf")?;
            dict.set_item(
                "__doc__",
                "Base exception for X448-Decaf (x448decaf-v1) key exchange and derivation errors.",
            )?;
            let ty = py
                .get_type::<PyType>()
                .call1(("X448DecafError", (base,), dict))?
                .cast_into::<PyType>()?;
            Ok(ty.unbind())
        })
        .map(|ty| ty.bind(py))
}

fn err_from_type(
    py: Python<'_>,
    get_ty: fn(Python<'_>) -> PyResult<&Bound<'_, PyType>>,
    msg: String,
) -> PyErr {
    match get_ty(py) {
        Ok(ty) => PyErr::from_type(ty.clone(), msg),
        Err(import_err) => import_err,
    }
}

fn invalid_seckey_err(py: Python<'_>, msg: String) -> PyErr {
    err_from_type(py, decaf448_invalid_seckey_error_type, msg)
}

fn invalid_pubkey_err(py: Python<'_>, msg: String) -> PyErr {
    err_from_type(py, decaf448_invalid_pubkey_error_type, msg)
}

fn invalid_tweak_err(py: Python<'_>, msg: String) -> PyErr {
    err_from_type(py, decaf448_invalid_tweak_error_type, msg)
}

fn x448_err(py: Python<'_>, msg: String) -> PyErr {
    err_from_type(py, x448_error_type, msg)
}

fn map_x448_error(py: Python<'_>, err: core_x448::Error) -> PyErr {
    let msg = err.to_string();
    match err {
        core_x448::Error::InvalidSecretKey
        | core_x448::Error::Decaf448(core_decaf::Error::InvalidSecretKey) => {
            invalid_seckey_err(py, msg)
        }
        core_x448::Error::InvalidPublicKey
        | core_x448::Error::Decaf448(core_decaf::Error::InvalidPublicKey) => {
            invalid_pubkey_err(py, msg)
        }
        core_x448::Error::Decaf448(core_decaf::Error::InvalidTweak) => invalid_tweak_err(py, msg),
        core_x448::Error::Decaf448(core_decaf::Error::InvalidScalar) => {
            err_from_type(py, decaf448_invalid_scalar_error_type, msg)
        }
        core_x448::Error::Decaf448(core_decaf::Error::InvalidElement) => {
            err_from_type(py, decaf448_invalid_element_error_type, msg)
        }
        core_x448::Error::Decaf448(
            core_decaf::Error::InvalidLength { .. } | core_decaf::Error::InvalidHex,
        ) => err_from_type(py, decaf448_error_type, msg),
        core_x448::Error::InvalidOutputLength | core_x448::Error::IdentitySharedSecret => {
            x448_err(py, msg)
        }
    }
}

fn map_decaf_domain_error(
    py: Python<'_>,
    err: core_decaf::Error,
    make_domain_err: fn(Python<'_>, String) -> PyErr,
) -> PyErr {
    match err {
        core_decaf::Error::InvalidLength { .. } | core_decaf::Error::InvalidHex => {
            make_domain_err(py, err.to_string())
        }
        other => map_x448_error(py, core_x448::Error::Decaf448(other)),
    }
}

/// Safe, `abi3-py39`-compatible extractor for Python `BytesLike`
/// (`bytes`, `bytearray`, or `memoryview`).
///
/// Any owned Rust copy (`bytearray`) is automatically wiped with
/// `x448decaf::zeroize` on `Drop`.
enum BytesLikeArg<'py> {
    Empty,
    Bytes(Bound<'py, PyBytes>),
    Owned(Vec<u8>),
}

impl BytesLikeArg<'_> {
    const fn empty() -> Self {
        Self::Empty
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Bytes(b) => b.as_bytes(),
            Self::Owned(v) => v.as_slice(),
        }
    }
}

impl Drop for BytesLikeArg<'_> {
    fn drop(&mut self) {
        if let Self::Owned(v) = self {
            core_x448::zeroize(v.as_mut_slice());
        }
    }
}

impl<'a, 'py> FromPyObject<'a, 'py> for BytesLikeArg<'py> {
    type Error = PyErr;

    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(b) = obj.cast::<PyBytes>() {
            return Ok(Self::Bytes(b.to_owned()));
        }
        if let Ok(ba) = obj.cast::<PyByteArray>() {
            return Ok(Self::Owned(ba.to_vec()));
        }
        if obj.is_instance_of::<PyMemoryView>() {
            let py_bytes = obj.call_method0("tobytes")?.cast_into::<PyBytes>()?;
            return Ok(Self::Bytes(py_bytes));
        }
        Err(PyTypeError::new_err(
            "expected a bytes-like object (bytes, bytearray, or memoryview)",
        ))
    }
}

fn extract_secret_key(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<core_x448::SecretKey> {
    let sk_cls = decaf448_secret_key_type(py)?;
    if obj.is_instance(sk_cls)? {
        let py_bytes = obj.call_method0("to_bytes")?.cast_into::<PyBytes>()?;
        return core_x448::SecretKey::from_slice(py_bytes.as_bytes())
            .map_err(|e| map_decaf_domain_error(py, e, invalid_seckey_err));
    }

    let pk_cls = decaf448_public_key_type(py)?;
    if obj.is_instance(pk_cls)? {
        return Err(PyTypeError::new_err(
            "expected decaf448.SecretKey or 56-byte bytes-like object, got decaf448.PublicKey",
        ));
    }

    match obj.extract::<BytesLikeArg<'_>>() {
        Ok(buf) => core_x448::SecretKey::from_slice(buf.as_bytes())
            .map_err(|e| map_decaf_domain_error(py, e, invalid_seckey_err)),
        Err(err) => {
            if err.is_instance_of::<PyTypeError>(py) {
                Err(PyTypeError::new_err(
                    "secret key must be a decaf448.SecretKey or 56-byte bytes-like object",
                ))
            } else {
                Err(err)
            }
        }
    }
}

fn extract_public_key(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<core_x448::PublicKey> {
    let pk_cls = decaf448_public_key_type(py)?;
    if obj.is_instance(pk_cls)? {
        let py_bytes = obj.call_method0("to_bytes")?.cast_into::<PyBytes>()?;
        return core_x448::PublicKey::from_slice(py_bytes.as_bytes())
            .map_err(|e| map_decaf_domain_error(py, e, invalid_pubkey_err));
    }

    let sk_cls = decaf448_secret_key_type(py)?;
    if obj.is_instance(sk_cls)? {
        return Err(PyTypeError::new_err(
            "expected decaf448.PublicKey or 56-byte bytes-like object, got decaf448.SecretKey",
        ));
    }

    match obj.extract::<BytesLikeArg<'_>>() {
        Ok(buf) => core_x448::PublicKey::from_slice(buf.as_bytes())
            .map_err(|e| map_decaf_domain_error(py, e, invalid_pubkey_err)),
        Err(err) => {
            if err.is_instance_of::<PyTypeError>(py) {
                Err(PyTypeError::new_err(
                    "peer public key must be a decaf448.PublicKey or 56-byte bytes-like object",
                ))
            } else {
                Err(err)
            }
        }
    }
}

fn extract_tweak(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<core_x448::Tweak> {
    let tweak_cls = decaf448_tweak_type(py)?;
    if obj.is_instance(tweak_cls)? {
        let py_bytes = obj.call_method0("to_bytes")?.cast_into::<PyBytes>()?;
        return core_x448::Tweak::from_slice(py_bytes.as_bytes())
            .map_err(|e| map_decaf_domain_error(py, e, invalid_tweak_err));
    }

    let sk_cls = decaf448_secret_key_type(py)?;
    if obj.is_instance(sk_cls)? {
        return Err(PyTypeError::new_err(
            "expected decaf448.Tweak or 56-byte bytes-like object, got decaf448.SecretKey",
        ));
    }

    let pk_cls = decaf448_public_key_type(py)?;
    if obj.is_instance(pk_cls)? {
        return Err(PyTypeError::new_err(
            "expected decaf448.Tweak or 56-byte bytes-like object, got decaf448.PublicKey",
        ));
    }

    match obj.extract::<BytesLikeArg<'_>>() {
        Ok(buf) => core_x448::Tweak::from_slice(buf.as_bytes())
            .map_err(|e| map_decaf_domain_error(py, e, invalid_tweak_err)),
        Err(err) => {
            if err.is_instance_of::<PyTypeError>(py) {
                Err(PyTypeError::new_err(
                    "tweak must be a decaf448.Tweak or 56-byte bytes-like object",
                ))
            } else {
                Err(err)
            }
        }
    }
}

fn extract_decaf_key_pair(
    py: Python<'_>,
    obj: &Bound<'_, PyAny>,
) -> PyResult<core_x448::SecretKey> {
    if let Ok(kp) = obj.cast::<KeyPair>() {
        return Ok(kp.borrow().inner(py)?.secret_key().clone());
    }
    let dkp_cls = decaf448_key_pair_type(py)?;
    if obj.is_instance(dkp_cls)? {
        let sk_obj = obj.call_method0("secret_key")?;
        let py_bytes = sk_obj.call_method0("to_bytes")?.cast_into::<PyBytes>()?;
        return core_x448::SecretKey::from_slice(py_bytes.as_bytes())
            .map_err(|e| map_decaf_domain_error(py, e, invalid_seckey_err));
    }
    Err(PyTypeError::new_err(
        "expected a decaf448.KeyPair or x448decaf.KeyPair instance",
    ))
}

fn extract_output_length(py: Python<'_>, length: &Bound<'_, PyInt>) -> PyResult<usize> {
    if length.le(0i32)? {
        return Err(x448_err(
            py,
            core_x448::Error::InvalidOutputLength.to_string(),
        ));
    }
    let len_isize: isize = length.extract()?;
    usize::try_from(len_isize)
        .map_err(|_| PyValueError::new_err("invalid derived key output length"))
}

fn derive_key_bytes<'py>(
    py: Python<'py>,
    sk: &core_x448::SecretKey,
    peer_pk: &core_x448::PublicKey,
    out_len: usize,
    context: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    PyBytes::new_with(py, out_len, |buf| {
        core_x448::derive_key(sk, peer_pk, context, buf).map_err(|err| {
            core_x448::zeroize(buf);
            map_x448_error(py, err)
        })
    })
}

/// Default 32-byte (256-bit) symmetric shared key derived by `exchange`.
///
/// Automatically zeroized in memory when dropped or explicitly via
/// `SharedKey.zeroize()`, redacts its contents in `repr()`/`str()`, and
/// compares in constant time in `==` / `!=`.
#[pyclass(module = "x448decaf", eq)]
#[derive(Clone, PartialEq, Eq)]
pub struct SharedKey(core_x448::SharedKey);

#[pymethods]
impl SharedKey {
    /// Derived shared key byte length (`32`).
    #[classattr]
    const LEN: usize = core_x448::SharedKey::LEN;

    /// Returns the 32 derived shared key bytes.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.as_bytes())
    }

    /// Returns the 64-character lowercase hexadecimal encoding of this shared key.
    fn to_hex(&self) -> String {
        format!("{:x}", self.0)
    }

    /// Returns `True` if all 32 bytes are zero in constant time.
    fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    /// Explicitly overwrites all 32 bytes of this shared key with zeros in memory.
    fn zeroize(&mut self) {
        self.0.zeroize();
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _exc_type: &Bound<'_, PyAny>,
        _exc_val: &Bound<'_, PyAny>,
        _exc_tb: &Bound<'_, PyAny>,
    ) {
        self.zeroize();
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.to_bytes(py)
    }

    fn __len__(&self) -> usize {
        core_x448::SharedKey::LEN
    }

    fn __repr__(&self) -> &'static str {
        "SharedKey([REDACTED])"
    }
}

/// Validated Decaf448 key pair bundling a `SecretKey` and its immutably derived
/// `PublicKey` (`pk = sk * G`).
///
/// Automatically zeroized in memory when dropped or explicitly via
/// `KeyPair.zeroize()`.
#[pyclass(module = "x448decaf", eq)]
#[derive(Clone)]
pub struct KeyPair(Option<core_x448::KeyPair>);

impl PartialEq for KeyPair {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

#[pymethods]
impl KeyPair {
    /// Constructs a `KeyPair` from a `decaf448.SecretKey` or 56 canonical
    /// little-endian secret key bytes in `[1, l - 1]`.
    #[classmethod]
    fn from_secret_key(_cls: &Bound<'_, PyType>, sk: &Bound<'_, PyAny>) -> PyResult<Self> {
        let py = sk.py();
        let secret = extract_secret_key(py, sk)?;
        Ok(Self(Some(core_x448::KeyPair::from_secret_key(secret))))
    }

    /// Constructs a `KeyPair` from a `decaf448.KeyPair` or `x448decaf.KeyPair`.
    #[classmethod]
    fn from_decaf(cls: &Bound<'_, PyType>, kp: &Bound<'_, PyAny>) -> PyResult<Self> {
        let py = cls.py();
        let secret = extract_decaf_key_pair(py, kp)?;
        Ok(Self(Some(core_x448::KeyPair::from_secret_key(secret))))
    }

    /// Validates 56 canonical secret key bytes and derives the paired `PublicKey`.
    #[classmethod]
    fn from_bytes(cls: &Bound<'_, PyType>, data: BytesLikeArg<'_>) -> PyResult<Self> {
        let py = cls.py();
        core_x448::KeyPair::from_slice(data.as_bytes())
            .map(|kp| Self(Some(kp)))
            .map_err(|err| match err {
                core_x448::Error::Decaf448(decaf_err) => {
                    map_decaf_domain_error(py, decaf_err, invalid_seckey_err)
                }
                other => map_x448_error(py, other),
            })
    }

    /// Derives a `KeyPair` by reducing 112 uniform bytes modulo `l`
    /// (RFC 9496 Section 5.4 wide scalar reduction).
    #[classmethod]
    fn from_bytes_wide(_cls: &Bound<'_, PyType>, data: BytesLikeArg<'_>) -> PyResult<Self> {
        let py = _cls.py();
        core_x448::KeyPair::from_slice_wide(data.as_bytes())
            .map(|kp| Self(Some(kp)))
            .map_err(|err| match err {
                core_x448::Error::Decaf448(decaf_err) => {
                    map_decaf_domain_error(py, decaf_err, invalid_seckey_err)
                }
                other => map_x448_error(py, other),
            })
    }

    /// Alias for `KeyPair.from_bytes_wide` matching `decaf448.KeyPair`.
    #[classmethod]
    fn from_wide_bytes(cls: &Bound<'_, PyType>, data: BytesLikeArg<'_>) -> PyResult<Self> {
        Self::from_bytes_wide(cls, data)
    }

    /// Parses a 112-character hex secret key and derives the paired `PublicKey`.
    #[classmethod]
    fn from_hex(cls: &Bound<'_, PyType>, hex_str: &str) -> PyResult<Self> {
        let py = cls.py();
        core_x448::KeyPair::from_str(hex_str)
            .map(|kp| Self(Some(kp)))
            .map_err(|err| match err {
                core_x448::Error::Decaf448(decaf_err) => {
                    map_decaf_domain_error(py, decaf_err, invalid_seckey_err)
                }
                other => map_x448_error(py, other),
            })
    }

    /// Converts this key pair into a shared `decaf448.KeyPair`.
    fn to_decaf<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let sk = self.secret_key(py)?;
        sk.call_method0("key_pair")
    }

    /// Returns a `decaf448.SecretKey` copy of this key pair's secret key.
    fn secret_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let kp = self.inner(py)?;
        let sk_cls = decaf448_secret_key_type(py)?;
        let raw = PyBytes::new(py, kp.secret_key().as_bytes());
        sk_cls.call_method1("from_bytes", (raw,))
    }

    /// Returns this key pair's derived `decaf448.PublicKey`.
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let kp = self.inner(py)?;
        let pk_cls = decaf448_public_key_type(py)?;
        let raw = PyBytes::new(py, kp.public_key().as_bytes());
        pk_cls.call_method1("from_bytes", (raw,))
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peer_pk` and
    /// returns a 32-byte `SharedKey`.
    #[pyo3(signature = (peer_pk, context = BytesLikeArg::empty()))]
    fn exchange(
        &self,
        py: Python<'_>,
        peer_pk: &Bound<'_, PyAny>,
        context: BytesLikeArg<'_>,
    ) -> PyResult<SharedKey> {
        let kp = self.inner(py)?;
        let pk = extract_public_key(py, peer_pk)?;
        kp.exchange(&pk, context.as_bytes())
            .map(SharedKey)
            .map_err(|err| map_x448_error(py, err))
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peer_pk` and
    /// derives `length` (`>= 1`) bytes of SHAKE256 key material.
    #[pyo3(signature = (peer_pk, length, context = BytesLikeArg::empty()))]
    fn derive_key<'py>(
        &self,
        py: Python<'py>,
        peer_pk: &Bound<'py, PyAny>,
        length: &Bound<'py, PyInt>,
        context: BytesLikeArg<'py>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let kp = self.inner(py)?;
        let pk = extract_public_key(py, peer_pk)?;
        let out_len = extract_output_length(py, length)?;
        derive_key_bytes(py, kp.secret_key(), &pk, out_len, context.as_bytes())
    }

    /// Returns a new additively tweaked `KeyPair`: `(sk + tweak mod l, pk + tweak * G)`.
    fn tweak_add(&self, py: Python<'_>, tweak: &Bound<'_, PyAny>) -> PyResult<Self> {
        let kp = self.inner(py)?;
        let tw = extract_tweak(py, tweak)?;
        kp.tweak_add(&tw)
            .map(|out| Self(Some(out)))
            .map_err(|err| map_x448_error(py, err))
    }

    /// Returns an independent copy of this key pair.
    fn clone(&self, py: Python<'_>) -> PyResult<Self> {
        Ok(Self(Some(self.inner(py)?.clone())))
    }

    /// Explicitly wipes this key pair's secret material in memory.
    ///
    /// Dropping `self.0` in place invokes `decaf448::SecretKey::drop` directly
    /// on the underlying storage without extra copies or curve operations.
    /// Subsequent operations on the zeroized `KeyPair` raise `InvalidSecretKeyError`.
    fn zeroize(&mut self) {
        self.0 = None;
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _exc_type: &Bound<'_, PyAny>,
        _exc_val: &Bound<'_, PyAny>,
        _exc_tb: &Bound<'_, PyAny>,
    ) {
        self.zeroize();
    }

    fn __repr__(&self) -> &'static str {
        if self.0.is_some() {
            "KeyPair([REDACTED])"
        } else {
            "KeyPair([ZEROIZED])"
        }
    }
}

impl KeyPair {
    fn inner(&self, py: Python<'_>) -> PyResult<&core_x448::KeyPair> {
        self.0
            .as_ref()
            .ok_or_else(|| invalid_seckey_err(py, "key pair has been zeroized".to_owned()))
    }
}

/// Performs a symmetric `x448decaf-v1` key exchange and returns a 32-byte `SharedKey`.
///
/// Accepts `decaf448.SecretKey` / `decaf448.PublicKey` objects or canonical
/// 56-byte bytes-like buffers (`bytes`, `bytearray`, `memoryview`). Swapped
/// key classes (`PublicKey` as `sk` or `SecretKey` as `peer_pk`) raise `TypeError`.
#[pyfunction]
#[pyo3(signature = (sk, peer_pk, context = BytesLikeArg::empty()))]
fn exchange<'py>(
    py: Python<'py>,
    sk: &Bound<'py, PyAny>,
    peer_pk: &Bound<'py, PyAny>,
    context: BytesLikeArg<'py>,
) -> PyResult<SharedKey> {
    let secret = extract_secret_key(py, sk)?;
    let pk = extract_public_key(py, peer_pk)?;
    core_x448::exchange(&secret, &pk, context.as_bytes())
        .map(SharedKey)
        .map_err(|err| map_x448_error(py, err))
}

/// Performs a symmetric `x448decaf-v1` key exchange and derives `length` (`>= 1`)
/// bytes of domain-separated SHAKE256 key material.
///
/// Distinct `length` values are bound into the transcript via `u64_le(length)`
/// and produce cryptographically independent outputs.
#[pyfunction]
#[pyo3(signature = (sk, peer_pk, length, context = BytesLikeArg::empty()))]
fn derive_key<'py>(
    py: Python<'py>,
    sk: &Bound<'py, PyAny>,
    peer_pk: &Bound<'py, PyAny>,
    length: &Bound<'py, PyInt>,
    context: BytesLikeArg<'py>,
) -> PyResult<Bound<'py, PyBytes>> {
    let secret = extract_secret_key(py, sk)?;
    let pk = extract_public_key(py, peer_pk)?;
    let out_len = extract_output_length(py, length)?;
    derive_key_bytes(py, &secret, &pk, out_len, context.as_bytes())
}

/// Performs a symmetric `x448decaf-v1` key exchange directly on a `decaf448.KeyPair`
/// or `x448decaf.KeyPair` and returns a 32-byte `SharedKey`.
#[pyfunction]
#[pyo3(signature = (kp, peer_pk, context = BytesLikeArg::empty()))]
fn exchange_keypair<'py>(
    py: Python<'py>,
    kp: &Bound<'py, PyAny>,
    peer_pk: &Bound<'py, PyAny>,
    context: BytesLikeArg<'py>,
) -> PyResult<SharedKey> {
    let secret = extract_decaf_key_pair(py, kp)?;
    let pk = extract_public_key(py, peer_pk)?;
    core_x448::exchange(&secret, &pk, context.as_bytes())
        .map(SharedKey)
        .map_err(|err| map_x448_error(py, err))
}

/// Performs a symmetric `x448decaf-v1` key derivation directly on a `decaf448.KeyPair`
/// or `x448decaf.KeyPair`.
#[pyfunction]
#[pyo3(signature = (kp, peer_pk, length, context = BytesLikeArg::empty()))]
fn derive_keypair<'py>(
    py: Python<'py>,
    kp: &Bound<'py, PyAny>,
    peer_pk: &Bound<'py, PyAny>,
    length: &Bound<'py, PyInt>,
    context: BytesLikeArg<'py>,
) -> PyResult<Bound<'py, PyBytes>> {
    let secret = extract_decaf_key_pair(py, kp)?;
    let pk = extract_public_key(py, peer_pk)?;
    let out_len = extract_output_length(py, length)?;
    derive_key_bytes(py, &secret, &pk, out_len, context.as_bytes())
}

#[pymodule]
fn _x448decaf(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();

    m.add("DOMAIN_TAG", core_x448::DOMAIN_TAG)?;
    m.add("SHARED_KEY_LEN", core_x448::SHARED_KEY_LEN)?;
    m.add("X448DecafError", x448_error_type(py)?)?;

    m.add_class::<SharedKey>()?;
    m.add_class::<KeyPair>()?;

    m.add_function(wrap_pyfunction!(exchange, m)?)?;
    m.add_function(wrap_pyfunction!(derive_key, m)?)?;
    m.add_function(wrap_pyfunction!(exchange_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(derive_keypair, m)?)?;

    Ok(())
}
