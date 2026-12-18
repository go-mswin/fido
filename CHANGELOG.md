# Changelog

## Unreleased

Fixes the non-blocking findings posted on PR #1.

* CI: the Windows-only test filter named tests that do not exist (only
  `Layout` matched); it now names `TestStructLayouts` and
  `TestDevicesDoesNotFail`, and the comment no longer cites an HRESULT table.
* Fuzz: `FuzzDecodeUTF16` has a committed corpus under `testdata/fuzz`.
* A read that completes just before its cancellation returns the report
  instead of the cancellation error (`GetOverlappedResult` with wait after
  `CancelIoEx`).
* `Send` reads the byte count through `GetOverlappedResult` also on an
  immediate completion, and refuses a short write.
* `OpenDevice` refuses a device whose reports are not 64 bytes, with a clear
  error; `Devices` still lists it.
* New `ErrAccessDenied` (wraps `os.ErrPermission`): ACCESS_DENIED to an
  elevated process is no longer reported as `ErrNotElevated`.

## v0.1.0

First release: raw HID transport for FIDO keys on Windows (elevated only).
