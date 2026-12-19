# go-mswin/fido

A raw HID transport for FIDO security keys on Windows, in pure Go (no cgo). It
moves the 64-byte CTAPHID reports to and from a key, so that
[go-authn/fido](https://github.com/go-authn/fido) can speak CTAP over it. It is
the Windows sibling of [go-macos/fido](https://github.com/go-macos/fido) and
[go-gnulinux/fido](https://github.com/go-gnulinux/fido), with the same shape.

```go
key, err := fido.Open(ctx) // *authn.Key, ready to use
if errors.Is(err, fido.ErrNotElevated) {
    // Windows refused to open the key: this process is not elevated.
}
```

## This works for an ELEVATED process only

Read this before adopting the package.

Since Windows 10 version 1903, a process that is not elevated cannot open a
FIDO HID device (usage page 0xF1D0, usage 0x01): Windows reserves the keys for
its own WebAuthn service. An elevated process (run as administrator) can.
Opening a key from a normal process fails with `ACCESS_DENIED`, which this
package reports as `ErrNotElevated`, and `Elevated()` tells a program up front
whether it can succeed at all. An elevated process that is still refused gets
`ErrAccessDenied` (wrapping `os.ErrPermission`) instead: elevation is then not
the cause, and another holder of the device or a policy is.

`OpenDevice` refuses a device whose reports are not 64 bytes (65 with the
report ID) with an error naming the declared sizes; `Devices` still lists it.

This is the very limit that
[go-mswin/webauthn](https://github.com/go-mswin/webauthn) names in its section
"Why this is not a CTAP transport": a CTAP transport would work only for
administrators, so that package calls `webauthn.dll` instead, which is the
right choice for nearly every program. Use go-mswin/webauthn by default. Use
this package only when you must drive the key yourself and can run elevated,
for example to require user verification by fingerprint without ever
offering the key's PIN, which the `webauthn.dll` dialog always does.

Enumeration (`Devices`) opens each interface with no access rights and does not
need elevation; only `Open`/`OpenDevice` do. That is the design intent and it
is unmeasured, see below.

## API

| | |
|---|---|
| `Elevated() bool` | whether the process token is elevated |
| `Devices() ([]Device, error)` | FIDO keys attached: path, VID, PID, name, serial |
| `Transport() (authn.Transport, error)` | the first key as a go-authn transport |
| `OpenDevice(Device) (authn.Transport, error)` | a chosen key |
| `Open(ctx) (*authn.Key, error)` | the first key, wrapped by `authn.Open` |
| `ReportSize`, `UsagePageFIDO`, `UsageCTAPHID` | 64, 0xF1D0, 0x01 |
| `ErrNoKey`, `ErrNotElevated`, `ErrAccessDenied`, `ErrBusy`, `ErrUnsupported` | match with `errors.Is` |

Compared with the siblings: the same `Device`, `Devices`, `Transport`,
`OpenDevice`, `Open`, `ErrNoKey`, `ReportSize` and `UsagePageFIDO`. Windows has
`ErrNotElevated` where Linux has `ErrPermission` (the cause and the remedy
differ), plus `ErrBusy` for a sharing violation. `Receive` honours the
context's cancellation and deadline; `Close` aborts a pending read.

## How it works

* Enumeration: `SetupDiGetClassDevsW` over the HID interface GUID
  (`HidD_GetHidGuid`) for present device interfaces, then
  `SetupDiEnumDeviceInterfaces` and the two-call `SetupDiGetDeviceInterfaceDetailW`.
  The device path is treated as opaque: Microsoft says not to parse it.
* Identification: `HidD_GetAttributes` for vendor and product ID,
  `HidD_GetPreparsedData` + `HidP_GetCaps` for the usage page, the usage and
  the report lengths. Only 0xF1D0 / 0x01 is kept. `HIDP_CAPS` lengths include
  the report-ID byte, so a 64-byte report is 65 bytes with ID 0; the package
  adds and strips it.
* I/O: `CreateFileW` with `FILE_FLAG_OVERLAPPED`, `ReadFile` and `WriteFile`
  with an `OVERLAPPED` that lives on the heap until the kernel is done with it,
  `GetOverlappedResult` (the byte count of reads and writes alike is read
  there, and a short write is refused), and `CancelIoEx` when the context ends
  or the transport closes; a read that completed just before the cancellation
  returns its report rather than the cancellation error.
* Framing: the 64-byte packets of the CTAPHID transport (CTAP 2.1 section
  11.2) are `go-authn/fido`'s business; this package moves whole reports.

## Untrusted input

Every length the OS or the device returns is bounded before it sizes an
allocation: the interface detail (64 KiB), report lengths (1..1024 bytes after
the report ID), strings (512 UTF-16 units), and the enumeration itself (4096
interfaces). Short, long, unterminated and non-zero-ID reads are refused. The
parsers of those buffers have fuzz targets with the corpus committed under
`testdata/fuzz`; fuzzing found, and a regression test now pins, a negative
declared size that panicked the framing helpers.

## 64-bit Windows only

The structure layouts here are 64-bit truths (`SP_DEVICE_INTERFACE_DATA` is 32
bytes on amd64 and arm64, 28 on 386), so, like go-mswin/win32 and
go-mswin/webauthn, `windows/386` and every other OS get a stub whose
functions return `ErrUnsupported` naming the architecture. Everything that
needs no Windows (framing, bounds, error mapping) is plain Go tested on every
platform; the struct sizes are asserted by a test that runs on a Windows runner
only.

## What is NOT measured

No Windows machine with a security key was available, and a CI runner has none.
The Windows code compiles and passes `go vet` for amd64 and arm64, and the
layout test and the no-key enumeration test run on a Windows runner, but
**the hardware path has never run**: opening a key, the overlapped read and
write, cancellation, and in particular the assumption that a zero-access open
for enumeration is allowed without elevation. Treat the first run on a real
key as a measurement, not a confirmation.

## Sources opened

* FIDO Client to Authenticator Protocol (CTAP) 2.1, section 11.2 USB HID
  transport: usage page 0xF1D0, usage 0x01, two 64-byte endpoints.
* Microsoft Learn: `SetupDiGetClassDevsW`, `SetupDiGetDeviceInterfaceDetailW`,
  `HidD_GetHidGuid`, `HidD_GetAttributes`, `HidD_GetPreparsedData`,
  `HidP_GetCaps` / `HIDP_CAPS`, synchronous and asynchronous I/O,
  `CancelIoEx`, `GetOverlappedResult`.
* go-mswin/webauthn README, "Why this is not a CTAP transport" and "64-bit
  Windows only".

## License

BSD-3-Clause.
