# Hygon HG3X50 SDF Provider Profile

## Scope

The Hygon profile uses the existing `org.liuzx.jce.api.SdfDevice` façade and the internal GM/T 0018 JNA binding. No Hygon, JNA, handle or filesystem type is exposed by the public API.

Supported runtime operations:

- device/session lifecycle;
- device information and capability projection;
- SM2 signing public-key export;
- SM2 message and pre-computed digest signing;
- RSA 2048 signing when supported by the installed BIOS/TKM/SDF combination.

Key generation, import, deletion, backup, recovery and factory reset are outside the façade scope.

## Configuration

Use externally supplied system properties:

```text
liuzx.sdf.vendor=Hygon
liuzx.sdf.library.path=<APPROVED_LIBHYSDF_FILE>
liuzx.sdf.vendor-config.path=<APPROVED_CONFIG_PATH>
liuzx.sdf.rsa-key-layout=packed
liuzx.sdf.session.pool-size=<APPROVED_POOL_SIZE>
liuzx.sdf.session.borrow-timeout-ms=<APPROVED_TIMEOUT>
```

The bundled profile contains the conventional Linux x86-64 library location only as a default. Production should pass the path approved by artifact verification. Credentials and key indexes must not be placed in a profile or system property.

## ABI Notes

The checked-in contract is based on the delivered Hygon `hysdf.h`:

- `ECCrefPublicKey`: 132 bytes;
- `ECCSignature`: 128 bytes;
- RSA internal keys: 2048 bits;
- Hygon RSA public-key payload: `bits + m[256] + e[256]`.

The provider uses its larger generic RSA receive buffer with `rsaKeyLayout=packed`; only the contiguous Hygon 2048-bit prefix is decoded. This must be confirmed against the actual installed `hygon-sdf 2.3.x` library before production approval.

## Security and Lifecycle

- One process-level device handle is shared by the bounded session pool.
- Private-key access is acquired per operation and released in `finally`.
- PIN bytes are temporary and cleared after native use.
- Session borrow timeout is bounded.
- RSA capability absence is an error; no software private-key fallback is permitted.
- Native loader failures are sanitized and do not print paths or dynamic-linker details.

## Hardware Acceptance

On an approved HG3X50 test host, verify:

1. installed BIOS, HCT, TKM and Hygon SDF versions;
2. actual exported symbols and dynamic dependencies;
3. structure sizes against the installed header;
4. device/session open and close;
5. SM2 message and digest signatures with independent verification;
6. RSA 2048 signature when advertised;
7. authorization failure and DA protection behavior;
8. session exhaustion, shutdown and restart recovery.

Record versions and digest prefixes only. Do not record PINs, native key indexes, device serial numbers, absolute paths, messages or signature values.
