"""Access control: login, private-only IP allowlist, and the CA-unlock vault.

The CA passphrase is held only in this process's memory (the vault below), keyed
by the login session's ID. It is never written to disk and never placed in the
cookie itself, and it expires after a configurable timeout or as soon as the
login session ends.
"""
import ipaddress
import secrets
import time
from functools import wraps

from flask import g, session, request, redirect, url_for, flash

from werkzeug.security import check_password_hash

# session ID -> (passphrase, expires_at_epoch)
_VAULT = {}

# Process-global CA passphrase, used only by the "persist across restart" option.
# Loaded at startup from a machine-key-wrapped blob; applies to every session.
_GLOBAL = {"passphrase": None}


def set_global_passphrase(passphrase):
    _GLOBAL["passphrase"] = passphrase

def clear_global_passphrase():
    _GLOBAL["passphrase"] = None


# ---------------------------------------------------------------- IP allowlist
def parse_allowlist(entries):
    """Parse allowlist entries into networks, keeping only private ones."""
    nets, rejected = [], []
    for entry in entries or []:
        entry = str(entry).strip()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            rejected.append((entry, "not a valid IP or CIDR"))
            continue
        if not _is_private_net(net):
            rejected.append((entry, "not a private/LAN range — refused"))
            continue
        nets.append(net)
    return nets, rejected


def _is_private_net(net):
    return net.is_private or net.is_loopback or net.is_link_local


def _client_ip():
    # We bind directly on the LAN (no reverse proxy assumed), so remote_addr is
    # the real peer. We deliberately do NOT trust X-Forwarded-For here.
    return request.remote_addr or ""


def ip_permitted(allowlist_nets):
    """Return (ok, reason). Public source IPs are always refused."""
    raw = _client_ip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False, f"unrecognized client address '{raw}'"
    if not (ip.is_private or ip.is_loopback or ip.is_link_local):
        return False, f"external address {raw} is not allowed"
    if allowlist_nets:
        if not any(ip in net for net in allowlist_nets):
            return False, f"{raw} is not in the configured LAN allowlist"
    return True, None


# --------------------------------------------------------------------- login
# The cookie holds only a random session ID; sessions.SessionStore decides whether
# it is still valid. app.py calls configure() once at startup.
_SESSIONS = {"store": None, "cfg": None, "instance": ""}

# Background polling must not keep an unattended browser signed in.
PASSIVE_ENDPOINTS = {"notifications_unread"}


def configure(store, cfg, instance_token):
    _SESSIONS.update(store=store, cfg=cfg, instance=instance_token)

def _limits():
    cfg = _SESSIONS["cfg"]
    return (float(cfg["session_timeout_minutes"]) * 60,
            float(cfg["session_max_hours"]) * 3600)

def is_logged_in():
    """Validate the session against the server-side store (once per request)."""
    if "logged_in" not in g:
        cfg, sid = _SESSIONS["cfg"], session.get("sid")
        idle, maximum = _limits()
        g.logged_in = _SESSIONS["store"].validate(
            sid, cfg["auth"].get("password_hash"), idle, maximum,
            instance=_SESSIONS["instance"] if cfg.get("on_restart") == "relogin" else None,
            touch=request.endpoint not in PASSIVE_ENDPOINTS)
        if sid and not g.logged_in:
            _VAULT.pop(sid, None)
            session.pop("sid", None)
    return g.logged_in

def do_login(password_hash):
    """Start a fresh session bound to the password hash that was just verified.

    Passing the verified hash (rather than re-reading the config) means a login
    racing with a password change cannot end up bound to the new password.
    """
    store = _SESSIONS["store"]
    old = session.get("sid")
    if old:
        _VAULT.pop(old, None)
        store.revoke(old)
    session.clear()              # new session ID and new CSRF token
    store.purge(*_limits())
    session["sid"] = store.create(password_hash, _SESSIONS["instance"])
    session.permanent = True
    g.logged_in = True

def do_logout():
    sid = session.get("sid")
    session.clear()
    g.logged_in = False
    if sid:
        _VAULT.pop(sid, None)
        _SESSIONS["store"].revoke(sid)

def rotate_all_sessions(password_hash):
    """After a password change: end every session and CA unlock, then re-issue
    only the caller's (keeping its CA unlock and that unlock's expiry)."""
    mine = _VAULT.get(session.get("sid"))
    clear_all_passphrases()
    _SESSIONS["store"].revoke_all()
    do_login(password_hash)
    if mine and time.time() <= mine[1]:
        _VAULT[session["sid"]] = mine

def verify_password(password_hash, password):
    if not password_hash:
        return False
    return check_password_hash(password_hash, password)


# ---------------------------------------------------------------- CA unlock vault
def store_passphrase(passphrase, timeout_minutes):
    if not is_logged_in():
        raise RuntimeError("cannot unlock the CA without a login session")
    now = time.time()
    # Don't leave expired passphrases from abandoned sessions in memory.
    for sid, (_, expires) in list(_VAULT.items()):
        if now > expires:
            _VAULT.pop(sid, None)
    _VAULT[session["sid"]] = (passphrase, now + timeout_minutes * 60)

def get_passphrase():
    """Return the live CA passphrase, or None if locked/expired/not signed in.

    Checks the per-session vault first, then the process-global passphrase (set
    by the persist-across-restart option).
    """
    if not is_logged_in():
        return None
    sid = session["sid"]
    entry = _VAULT.get(sid)
    if entry:
        passphrase, expires = entry
        if time.time() <= expires:
            return passphrase
        _VAULT.pop(sid, None)
    return _GLOBAL["passphrase"]

def clear_passphrase():
    _VAULT.pop(session.get("sid"), None)

def clear_all_passphrases():
    """Forget every session's unlock (the CA passphrase or login changed)."""
    _VAULT.clear()

def is_unlocked():
    return get_passphrase() is not None


# ---------------------------------------------------------------- CSRF
def csrf_token():
    """Return the session CSRF token, creating one on first use."""
    tok = session.get("csrf_token")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["csrf_token"] = tok
    return tok

def csrf_valid():
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    good = session.get("csrf_token")
    return bool(good) and bool(sent) and secrets.compare_digest(sent, good)


# ------------------------------------------------------------- login throttle
# ip -> (fail_count, first_fail_epoch, locked_until_epoch)
_FAILS = {}

def login_blocked(ip, max_fails, window_s, lock_s):
    entry = _FAILS.get(ip)
    if not entry:
        return 0
    count, first, locked_until = entry
    now = time.time()
    if locked_until and now < locked_until:
        return int(locked_until - now)
    if locked_until and now >= locked_until:
        _FAILS.pop(ip, None)
        return 0
    if now - first > window_s:
        _FAILS.pop(ip, None)
    return 0

def record_login_failure(ip, max_fails, window_s, lock_s):
    now = time.time()
    count, first, _ = _FAILS.get(ip, (0, now, 0))
    if now - first > window_s:
        count, first = 0, now
    count += 1
    locked_until = now + lock_s if count >= max_fails else 0
    _FAILS[ip] = (count, first, locked_until)
    return locked_until

def clear_login_failures(ip):
    _FAILS.pop(ip, None)


# ----------------------------------------------------------------- redirects
def safe_next(target, default):
    """Return `target` only if it is a path on this site, else `default`.

    Rejects absolute and protocol-relative URLs, plus the backslash/control
    character variants that browsers normalize into them.
    """
    if (not target or not target.startswith("/") or target.startswith("//")
            or "\\" in target or any(ord(c) < 32 or ord(c) == 127 for c in target)):
        return default
    return target


# ---------------------------------------------------------------- decorators
def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not is_logged_in():
            return redirect(url_for("login", next=request.path))
        return view(*a, **kw)
    return wrapped
