# Grandparent

Grandparent is a simple wrapper that allows you to run a program with limited resources and access.
It is a rust rewrite of [parent](https://github.com/gardenerik/parent).

## Available options

### Resource limits

The resources available for the program can be limited using these options. The limits are enforced using the Linux
kernel's rlimit.

| Option               | Description                                                                |
|----------------------|----------------------------------------------------------------------------|
| `-m / --memory N`    | The program's maximum memory address space in kilobytes.                   |
| `-t / --cpu-time N`  | The program's maximum CPU time in milliseconds.                            |
| `-r / --real-time N` | The program's maximum real-time execution time in milliseconds.            |
| `--stack N`          | The program's stack size limit in kilobytes. (-1 for unlimited)            |
| `-f / --file-size N` | The program's maximum file size in kilobytes that it can create or modify. |
| `-p / --processes N` | The number of threads, or processes, the program can use.                  |

### I/O

Program's stdin, stdout, and stderr will by default be redirected to grandparent's. You can change this behaviour using these
options.

| Option               | Description                              |
|----------------------|------------------------------------------|
| `--stdin FILE`       | Redirect a file to the program's stdin.  |
| `--stdout FILE`      | Redirect the program's stdout to a file. |
| `--stderr FILE`      | Redirect the program's stdout to a file. |
| `--stderr-to-stdout` | Redirect the program's stderr to stdout. |

### File access

The program can access any file on the system by default. You can use these settings to restrict its access. Make sure 
you at least allow access to the program itself, since if you enable any of these options, the default behavior will be 
to prevent access to any files. File access is limited using Linux kernel's landlock. These options can be used multiple
times to allow access to multiple paths.

| Option                | Description                                                                          |
|-----------------------|--------------------------------------------------------------------------------------|
| `--fs-readonly PATH`  | Allow the program read from files or folders located under the provided path.        |
| `--fs-writeonly PATH` | Allow the program write to files of folders located under the provided path.         |
| `--fs-readwrite PATH` | Allow the program read or write to files of folders located under the provided path. |

### Environment

The program inherits environment variables by default. It is possible to disable default inheritance and pass additional
environment variables.

| Option             | Description                  |
|--------------------|------------------------------|
| `--env NAME VALUE` | Set an environment variable. |
| `--empty-env`      | Do not inherit environment.  |

### Program identity

The program can run with credentials different from grandparent's. This isolates the child's files, signals, and other credentials from the trusted wrapper while the wrapper retains control of the child's process group.

| Option                     | Description                                               |
|----------------------------|-----------------------------------------------------------|
| `--setuid UID`             | Run the program with this real, effective, and saved UID. |
| `--setgid GID`             | Run the program with this real, effective, and saved GID. |
| `--dangerously-allow-root` | Permit a child with UID 0 or GID 0.                       |

`--setuid` and `--setgid` must be used together and also clear supplementary groups. A child with UID 0 or GID 0 is refused unless `--dangerously-allow-root` is given.

Switching identity requires the wrapper to have effective and permitted `CAP_SETUID` and `CAP_SETGID`, plus `CAP_KILL` when the child's UID differs from the wrapper's UID so the wrapper can still kill the child's process group.

### Syscalls

The program cannot use `kill` (and some other) syscalls by default (eg to prevent it from sending `SIGSTOP` to grandparent) while `--seccomp-default` is not set.
You can use these options to allow or deny certain syscalls. But be careful when allowing syscalls, since it can be used to escape grandparent's restrictions.

| Option                     | Description                             |
|----------------------------|-----------------------------------------|
| `--seccomp-default POLICY` | Default policy for syscalls.            |
| `--seccomp-allow SYSCALL`  | Allow certain syscalls.                 |
| `--seccomp-deny SYSCALL`   | Deny certain syscalls (return ERRNO 1). |
| `--seccomp-kill SYSCALL`   | Deny certain syscalls (kill process).   |

### Miscelaneous options

| Option                   | Description                              |
|--------------------------|------------------------------------------|
| `--drop-caps`            | Drop the program's capabilities.         |
| `-s / --stats FILE`      | Save execution statistics to a file.     |

## Releasing

Version bumps are managed with [bumpver](https://github.com/mbarkhau/bumpver). From the `master`/`main` branch:

```sh
bumpver update --patch   # or --minor / --major
```

This updates `Cargo.toml` and `bumpver.toml`, syncs and commits `Cargo.lock`, creates a tag such as `v0.1.1`, and pushes the commit and tag. Pushing the tag triggers the `Release` GitHub Action, which builds a static `x86_64-unknown-linux-musl` binary and attaches it to a GitHub Release.
