# Userland

The userland of the Plane 9 Operating System.

## Build
Install the toolchains from the `libc` repository first:

```sh
../libc/toolchain/setup.sh
../libc/toolchain/rust/setup.sh
```

Then build every binary into `./build`, or into the directory given:

```sh
./build.sh [build-dir]
```

To put them in the images of the kernel, with the services that start them:

```sh
../kernel/scripts/build-user.sh
./install.sh [kernel-dir]          # default: ../kernel
../kernel/scripts/make-disk.sh     # overwrites ../kernel/disk.img
```

A program that is a service has its definition in `<name>/<name>.toml`.

Set `PLANE9_PREFIX` if the toolchain is not in `~/.local/plane9`.

## Layout
- `c/programs/<name>/`: a C program, built from its `.c` files, or by its own `build.sh`.
  `dash` has one, which downloads its source the first time. It is also `/bin/sh`.
- `rust/programs/<name>/`: a Rust crate, added to the workspace automatically.

Program names must be unique across both.
