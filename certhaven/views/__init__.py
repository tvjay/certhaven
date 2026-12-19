import re

from flask import Response, request

from .. import accounts
from ..crypto.certs import SUBJECT_KEYS
from ..security import current_user


def confirm_own_password(failed_action, detail="", field="admin_password"):
    """accounts.confirm_own_password for the logged-in user, with the password from this request's form."""
    accounts.confirm_own_password(current_user(), request.form.get(field, ""), request.remote_addr or "?",
                                  failed_action, detail)


# Someone who gets hold of an exported file can guess its password without limit, so this does not follow a
# lower account minimum.
FILE_MIN_PASSWORD = 12


def file_password(required=False):
    """The password for an exported key file, from this request's form. None when the user ticked the box to
    export without one, unless required."""
    password = request.form.get("password", "")
    if password != request.form.get("confirm", ""):
        raise ValueError("The passwords do not match.")
    if not password and not required:
        if not request.form.get("unencrypted"):
            raise ValueError("Enter a password for the file, or tick “Export without a password” to download it "
                             "unprotected.")
        return None
    if len(password) < FILE_MIN_PASSWORD:
        raise ValueError(f"Use at least {FILE_MIN_PASSWORD} characters for the file password.")
    return password


def subject_from_form(form):
    return {k: form.get(f"subj_{k}", "").strip() for k in SUBJECT_KEYS}


def subject_values(values):
    return {f"subj_{k}": v for k, v in values.items()}


def upload_or_text(file_field="file", text_field="text"):
    upload = request.files.get(file_field)
    if upload and upload.filename:
        return upload.read()
    return request.form.get(text_field, "").strip().encode()


def safe_filename(name, fallback):
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name or "").strip("._")
    return cleaned[:80] or fallback


def download(data, filename, mimetype):
    resp = Response(data, mimetype=mimetype)
    resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return resp
