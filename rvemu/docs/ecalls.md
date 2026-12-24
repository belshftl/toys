Four `ecall`s are available, following a calling convention similar to that of Linux syscalls. A program runnable on the emulator is intended to also be runnable on a Linux guest without requiring changes to the code.

# 1. ABI

The call number is in `a7`, arguments are in `a0` through `a5` (allowing for up to 6 arguments), and the return value is in `a0`. No secondary/wide return values are used; `a1` is never clobbered.

`a0` is the only clobbered register; other registers' values are preserved across the call.

Every call advances `pc` to the instruction following the `ecall` before returning. Every call additionally invalidates a held `lr.w`/`lr.d` reservation.

# 2. Errors

On failure, a call returns a negative integer corresponding to an *errno value*. The possible errno values are listed in the following table.

| Name     | Numeric value | Meaning                                                                                                    |
| -------- | ------------- | ---------------------------------------------------------------------------------------------------------- |
| `EBADF`  | -9            | bad file descriptor; only stdin/stdout/stderr are supported                                                |
| `EFAULT` | -14           | an input address is unaligned, or memory it represents is not fully mapped with the required permission(s) |
| `EINVAL` | -22           | invalid argument; for example, a nanosecond field greater than 999_999_999                                 |
| `EIO`    | -5            | any host I/O error                                                                                         |
| `ENOSYS` | -38           | unknown call number                                                                                        |

# 3. Call listing

A call with a call number not listed in this section fails with errno value `ENOSYS` (§2).

## 3.1. `exit`

The `exit` call uses call number 93.

The call takes the following arguments:
- `a0`: exit status

The call always succeeds, and does not return. The exit status, truncated to its low 8 bits, is reported as an exit code.

## 3.2. `read`

The `read` call uses call number 63.

The call takes the following arguments:
- `a0`: file descriptor
- `a1`: pointer to `a2` writable bytes, to place read data into
- `a2`: number of bytes to read into `a1`

The file descriptor at `a0` must be 0, to read from stdin; other file descriptors produce an `EBADF` error (see below).

If `a0` is 0, and `a2` is 0, the call immediately succeeds, having read 0 bytes, and as such written nothing.

On success, the call returns the signed number of bytes read (and, as such, written to the buffer), which may be 0 on end of input, and may be less than `a2`.

The following errno values are possible on error. If multiple error conditions are satisfied, the first error listed below is returned.
1. `EBADF`
2. `EFAULT`
3. `EIO`

## 3.3. `write`

The `write` call uses call number 64.

The call takes the following arguments:
- `a0`: file descriptor
- `a1`: pointer to `a2` readable bytes, holding the data to write
- `a2`: number of bytes to write from `a1`

The file descriptor at `a0` must be 1 or 2, to write to stdout or stderr respectively; other file descriptors produce an `EBADF` error (see below).

If `a0` is 1 or 2, and `a2` is 0, the call immediately succeeds, having written 0 bytes.

On success, the call returns the signed number of bytes written, which may be 0 if the output is for some reason no longer able to accept bytes, and may be less than `a2`.

The following errno values are possible on error. If multiple error conditions are satisfied, the first error listed below is returned.
1. `EBADF`
2. `EFAULT`
3. `EIO`

## 3.4. `nanosleep`

The `nanosleep` call uses call number 101.

The call takes the following arguments:
- `a0`: pointer to a readable `timespec` structure describing the requested time to sleep
- `a1`: must be 0, for compatibility with Linux

> Informative: Linux's `nanosleep` has a second argument, a pointer to which the remaining time is written if the sleep is interrupted. Nothing is written if the pointer is a null pointer, so `a1` is mandated to be 0 here.

If `a0` points to a readable `timespec` structure but `a1` is not 0, the call fails with `EINVAL`.

A `timespec` structure is laid out as follows:

| Byte offset | Byte size | Type                  | Name      | Description                               |
| ----------- | --------- | --------------------- | --------- | ----------------------------------------- |
| 0           | 8         | 64-bit signed integer | `tv_sec`  | whole seconds (must be non-negative)      |
| 8           | 8         | 64-bit signed integer | `tv_nsec` | nanoseconds (must be in [0, 999_999_999]) |

A `timespec` structure has a minimum alignment of 8 bytes.

> Informative: C definition:
>
> ```c
> struct timespec {
>     int64_t tv_sec;
>     int64_t tv_nsec;
> }
> ```

On success, execution is paused for at least the amount of time described by `a0`, returning 0.

The following errno values are possible on error. If multiple error conditions are satisfied, the first error listed below is returned.
1. `EFAULT`
2. `EINVAL`
