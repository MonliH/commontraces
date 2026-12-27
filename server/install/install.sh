#!/bin/sh
# Installs the commontraces cli on macOS and Linux:
#   curl -fsSL __SITE__/install.sh | sh
#
# With uv, it installs commontraces as a uv tool. Without uv, it uses Python
# 3.9+ and installs one file, commontraces.py, plus a `commontraces` command in
# ~/.local/bin. With neither, it installs uv first (https://docs.astral.sh/uv).
# Then it installs the privacy model (about 300 MB) and offers to log you in.
# To leave the model out:
#   curl -fsSL __SITE__/install.sh | sh -s -- --no-model
# COMMONTRACES_NO_MODEL=1 and COMMONTRACES_NO_LOGIN=1 skip those too.
set -eu

NO_MODEL="${COMMONTRACES_NO_MODEL:-}"
for arg in "$@"; do
  case "$arg" in
    --no-model) NO_MODEL=1 ;;
    *) printf '%s\n' "Unknown option: $arg. The one there is: --no-model"; exit 2 ;;
  esac
done

SITE="${COMMONTRACES_SITE:-__SITE__}"
WHEEL="__WHEEL__"

say() { printf '%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }
fetch() {  # fetch URL FILE
  if have curl; then curl -fsSL "$1" -o "$2"
  elif have wget; then wget -qO "$2" "$1"
  else say "Neither curl nor wget is installed."; exit 1
  fi
}

PY=""
NEW_UV=""
if ! have uv; then
  for p in python3 python; do
    path="$(command -v "$p" 2>/dev/null || true)"
    [ -n "$path" ] || continue
    # On a Mac without the developer tools, /usr/bin/python3 only offers to install them.
    if [ "$(uname -s)" = Darwin ] && [ "$path" = /usr/bin/python3 ] && ! xcode-select -p >/dev/null 2>&1; then
      continue
    fi
    if "$path" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
      PY="$path"; break
    fi
  done
  if [ -z "$PY" ]; then
    say "Python 3.9 or newer isn't installed, so this installs uv to run commontraces (https://docs.astral.sh/uv)."
    tmp="$(mktemp)"
    fetch https://astral.sh/uv/install.sh "$tmp"
    sh "$tmp"
    rm -f "$tmp"
    NEW_UV=1  # its installer has already put its folder on your PATH for new terminals
    PATH="${XDG_BIN_HOME:-$HOME/.local/bin}:$PATH"
    have uv || { say "uv didn't install. Install Python 3.9+ or uv yourself, then run this again."; exit 1; }
  fi
fi

if [ -z "$PY" ]; then
  say "Installing commontraces with uv..."
  uv tool install --force --quiet "$SITE/dl/$WHEEL"
  BIN="$(uv tool dir --bin 2>/dev/null || printf '%s' "$HOME/.local/bin")"
else
  say "Installing commontraces for $("$PY" -c 'import sys; print("Python %d.%d" % sys.version_info[:2])')..."
  DIR="${XDG_DATA_HOME:-$HOME/.local/share}/commontraces"
  BIN="$HOME/.local/bin"
  mkdir -p "$DIR" "$BIN"
  fetch "$SITE/commontraces.py" "$DIR/commontraces.py.new"
  mv "$DIR/commontraces.py.new" "$DIR/commontraces.py"
  cat > "$BIN/commontraces" <<WRAP
#!/bin/sh
exec "$PY" "$DIR/commontraces.py" "\$@"
WRAP
  chmod 755 "$BIN/commontraces"
fi

CT="$BIN/commontraces"
RUN=commontraces
say "Installed $("$CT" --version) at $CT"
[ -z "$NEW_UV" ] || RUN="$CT"
case ":$PATH:" in
  *":$BIN:"*) ;;
  *) # Put it on your PATH for new terminals, in the startup file your shell reads.
     RUN="$CT"
     case "${SHELL:-}" in
       */zsh) RC="$HOME/.zshrc" ;;
       */bash) if [ "$(uname -s)" = Darwin ]; then RC="$HOME/.bash_profile"; else RC="$HOME/.bashrc"; fi ;;
       *) RC="" ;;
     esac
     LINE="export PATH=\"$BIN:\$PATH\""
     if [ -n "$RC" ] && ! grep -qsF "$LINE" "$RC"; then
       printf '\n# added by the commontraces installer\n%s\n' "$LINE" >> "$RC"
       say "Added $BIN to your PATH in $RC. New terminals will find commontraces; in this one, use the full path."
     elif [ -z "$RC" ]; then
       say "$BIN isn't on your PATH. Add it in your shell's startup file to run commontraces by name."
     fi ;;
esac

# gitleaks looks for secrets on this machine, after the pattern rules. If this fails, the
# cli fetches it the first time it cleans a session.
if ! "$CT" gitleaks install >/dev/null 2>&1; then
  say "gitleaks (a secret scanner, 8 MB) couldn't be fetched now. The cli tries again when it first cleans a session."
fi

# The privacy model reads sessions on this machine. Without it, only the pattern rules run.
if [ -n "$NO_MODEL" ]; then
  "$CT" model skip >/dev/null 2>&1 || true  # or the cli would put it in before the first upload
  say "Skipped the privacy model. Only the pattern rules will run, and they miss names and addresses."
  say "To add it later: $RUN model install"
else
  say "Installing the privacy model (about 300 MB, runs on your machine)..."
  say "To skip the download, rerun with --no-model: curl -fsSL $SITE/install.sh | sh -s -- --no-model"
  if ! OUT="$("$CT" model install 2>&1)"; then
    say "$OUT"
    say "The privacy model install failed. Only the pattern rules will run, and they miss names and addresses."
    say "Retry with: $RUN model install"
  fi
fi

SITE_ARG=""
[ "$SITE" = "https://commontraces.org" ] || SITE_ARG=" --site $SITE"
SAID=""
if [ -z "${COMMONTRACES_NO_LOGIN:-}" ] && [ -t 1 ] && ! "$CT" --site "$SITE" whoami >/dev/null 2>&1; then
  say ""
  if "$CT" --site "$SITE" login; then SAID=1; else say "Login failed. To sign in, run: $RUN$SITE_ARG login"; fi
elif ! "$CT" --site "$SITE" whoami >/dev/null 2>&1; then
  say "Log in next:             $RUN$SITE_ARG login"
fi
# A login that just worked has said what to run next. Say it here when it didn't, or when
# this terminal needs the full path.
if [ -z "$SAID" ] || [ "$RUN" != commontraces ]; then
  say ""
  say "Share a session:         $RUN"
fi
