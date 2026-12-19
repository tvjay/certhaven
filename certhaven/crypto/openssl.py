"""Password-protecting exported keys with the openssl command.

The cryptography library fixes how much work guessing a file's password takes: 2,048 rounds for a PEM key, and the
same for the integrity check of a PKCS#12 file, whatever is chosen for its contents. openssl lets us set both.
"""
import os
import subprocess

# PKCS#12 stays lower because .NET refuses to open files over 300,000 rounds unless told otherwise.
PEM_ROUNDS = 600_000
PKCS12_ROUNDS = 300_000


def _run(args, data, password):
    """Run openssl with data on stdin and the password on its own pipe: nothing secret touches the disk or
    the command line, which other users on the server could read."""
    secret = password.encode()
    if len(secret) > 1000 or any(c in secret for c in b"\r\n\0"):
        raise ValueError("File passwords can have at most 1000 bytes and no line breaks.")
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, secret + b"\n")
    finally:
        os.close(write_fd)
    try:
        done = subprocess.run(["openssl", *args, "-passout", f"fd:{read_fd}"], input=data, capture_output=True,
                              pass_fds=(read_fd,), timeout=60)
    finally:
        os.close(read_fd)
    if done.returncode or not done.stdout:
        raise RuntimeError(f"openssl {args[0]} failed: {done.stderr.decode(errors='replace')[:500]}")
    return done.stdout


def encrypt_pem(key_pem, password):
    return _run(["pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256", "-iter", str(PEM_ROUNDS)],
                key_pem, password)


def pkcs12(name, pems, password):
    """pems: the private key, its certificate, then any chain certificates."""
    return _run(["pkcs12", "-export", "-name", name, "-keypbe", "AES-256-CBC", "-certpbe", "AES-256-CBC",
                 "-macalg", "SHA256", "-iter", str(PKCS12_ROUNDS)], b"".join(pems), password)
