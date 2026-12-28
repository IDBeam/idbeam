#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Touhid Shaikh
"""IDBeam for the desktop.

This window has no special rights. It reads your own status from the IDBeam
service, and starts `pkexec idbeam ...` for changes, so the system asks for
your password each time something important changes.
"""
import json
import os
import re
import socket
import subprocess
import sys
from datetime import datetime

try:
    from PySide6 import QtCore, QtGui, QtNetwork, QtWidgets
except ImportError:
    try:
        from PyQt6 import QtCore, QtGui, QtNetwork, QtWidgets
    except ImportError:
        sys.exit("IDBeam needs Qt for Python: sudo apt install python3-pyqt6")

Qt = QtCore.Qt
SOCKET = "/run/idbeam/control.sock"
BIN = "/usr/local/bin/idbeam"  # the .deb build changes this to /usr/bin
AUTOSTART = os.path.expanduser("~/.config/autostart/idbeam.desktop")
HERE = os.path.dirname(os.path.realpath(__file__))

LIGHT = dict(bg="#F4F7FA", panel="#FFFFFF", line="#D9E1EA", text="#0F172A", muted="#55637A",
             blue="#1D4ED8", blue_text="#FFFFFF", good="#067A66", warn="#9A5B00", bad="#B3261E",
             hover="#E9EFF6", field="#FFFFFF")
DARK = dict(bg="#0C1322", panel="#141E31", line="#2A3850", text="#EDF2F8", muted="#9DACC2",
            blue="#7199FF", blue_text="#0A1020", good="#2BD9B7", warn="#F0B45A", bad="#FF8F85",
            hover="#1C2941", field="#0F1829")


# ---------------------------------------------------------------- service

def query(cmd):
    """One question to the service. Returns None if it is not running."""
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(1)
            s.connect(SOCKET)
            s.sendall(json.dumps({"cmd": cmd}).encode() + b"\n")
            return json.loads(s.makefile().readline())
    except (OSError, ValueError):
        return None


def bluetooth_names(text):
    """The names of devices connected to this PC, from busctl's JSON list of BlueZ objects."""
    try:
        objects = json.loads(text)["data"][0]
        devices = [o["org.bluez.Device1"] for o in objects.values() if "org.bluez.Device1" in o]
        return {d[k]["data"] for d in devices if d.get("Connected", {}).get("data") is True for k in ("Name", "Alias") if k in d}
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        return set()


def route(x, names=()):
    """How one phone is connected: (text, tone)."""
    if x["online"] and x["via"] == "bluetooth":
        return "Connected over Bluetooth", "good"
    text = "Connected over the network" if x["online"] else "Not connected to IDBeam"
    if x["near"] or x["name"] in names:
        text += "  ·  Bluetooth connected"
    return text, "good" if x["online"] else "muted"


def user_service(*args):
    try:
        return subprocess.run(["systemctl", "--user", *args, "idbeam-ssh-agent.service"],
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None


def describe(h):
    """One history entry as (what happened, detail, tone)."""
    result = h.get("result", "")
    event = h.get("event", "")
    good = result in ("ok", "approved", "approved for 10 minutes", "allowed by timed approval", "sent",
                      "approved for the whole script", "approved by two people")
    tone = "good" if good else "muted"
    if result in ("reported as not me", "wrong number", "invalid signature", "decoy was run", "code mismatch", "wrong code") or event == "emergency":
        tone = "bad"
    elif result == "denied":
        tone = "warn"
    names = {"sudo": h.get("command", ""), "ssh": h.get("command", ""), "ask": h.get("command", ""),
             "unlock": "Unlock the screen", "lock": "Lock the screen", "auto_lock": "Locked: phone left the network",
             "walk_lock": "Locked: phone went out of Bluetooth range",
             "pair": "Pair " + h.get("device", ""), "revoke": "Remove " + h.get("device", ""),
             "revoke-watch": "Remove watch", "watch_removed": "Remove watch",
             "desktop": "Desktop prompt" + (": " + h["program"] if h.get("program") else ""),
             "otp": "One-time code" + ("" if h.get("command") in ("", "unnamed", None) else " for " + h["command"]),
             "script": "Script ended: " + h.get("command", ""), "test": "Test request", "sleep": "Put the PC to sleep",
             "access": "sudo access: " + h.get("command", ""), "emergency": "Emergency access",
             "watch_added": "Add " + h.get("watch", "watch"), "decoy": "Decoy command " + h.get("command", "")}
    return names.get(event, event), result[:1].upper() + result[1:], tone


# ---------------------------------------------------------------- widgets

class Label(QtWidgets.QLabel):
    def __init__(self, text="", role="body", tone=None, wrap=True):
        super().__init__(text)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setWordWrap(wrap)
        self.setProperty("role", role)
        if tone:
            self.setProperty("tone", tone)
        if role == "code":
            self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

    def set(self, text, tone=None):
        self.setText(text)
        if tone and self.property("tone") != tone:
            self.setProperty("tone", tone)
            self.style().unpolish(self)
            self.style().polish(self)


def button(text, on_click, kind="plain"):
    b = QtWidgets.QPushButton(text)
    b.setProperty("kind", kind)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    b.clicked.connect(lambda *_: on_click())
    return b


def row(*items, stretch=0):
    """Widgets side by side; the one at index `stretch` takes the spare room."""
    w = QtWidgets.QWidget()
    l = QtWidgets.QHBoxLayout(w)
    l.setContentsMargins(0, 0, 0, 0)
    l.setSpacing(12)
    for i, it in enumerate(items):
        l.addWidget(it, 1 if i == stretch else 0, Qt.AlignmentFlag.AlignVCenter)
    if stretch is None:
        l.addStretch(1)
    return w


def stack(*items, gap=3):
    w = QtWidgets.QWidget()
    l = QtWidgets.QVBoxLayout(w)
    l.setContentsMargins(0, 0, 0, 0)
    l.setSpacing(gap)
    for it in items:
        l.addWidget(it)
    return w


class Panel(QtWidgets.QFrame):
    """A bordered group whose rows are separated by hairlines."""

    def __init__(self, *rows):
        super().__init__()
        self.setObjectName("panel")
        self.box = QtWidgets.QVBoxLayout(self)
        self.box.setContentsMargins(0, 0, 0, 0)
        self.box.setSpacing(0)
        for r in rows:
            self.add(r)

    def add(self, w):
        if self.box.count():
            line = QtWidgets.QFrame()
            line.setObjectName("line")
            line.setFixedHeight(1)
            self.box.addWidget(line)
        holder = QtWidgets.QWidget()
        l = QtWidgets.QVBoxLayout(holder)
        l.setContentsMargins(18, 13, 18, 13)
        l.addWidget(w)
        self.box.addWidget(holder)


class Page(QtWidgets.QScrollArea):
    def __init__(self, title):
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.title = title
        self.body = None

    def fill(self, *items):
        """Replaces the content but keeps the scroll position."""
        pos = self.verticalScrollBar().value()
        outer = QtWidgets.QWidget()
        outer.setObjectName("page")
        h = QtWidgets.QHBoxLayout(outer)
        h.setContentsMargins(36, 30, 36, 36)
        inner = QtWidgets.QWidget()
        inner.setMaximumWidth(760)
        l = QtWidgets.QVBoxLayout(inner)
        l.setContentsMargins(0, 0, 0, 0)
        l.setSpacing(12)
        for it in (Label(self.title, "title"), *items):
            if isinstance(it, int):
                l.addSpacing(it)
            else:
                l.addWidget(it)
        l.addStretch(1)
        h.addWidget(inner, 10)
        h.addStretch(1)
        self.setWidget(outer)
        QtCore.QTimer.singleShot(0, lambda: self.verticalScrollBar().setValue(pos))


# ---------------------------------------------------------------- pairing

class PairDialog(QtWidgets.QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Pair a phone")
        self.setMinimumWidth(440)
        self.paired = False
        self.heading = Label("Waiting for your password…", "heading")
        self.text = Label("Pairing decides who can approve commands on this PC, so the system checks it is you.", "muted")
        self.code = QtWidgets.QLineEdit()
        self.code.setObjectName("code")
        self.code.setMaxLength(7)
        self.code.setPlaceholderText("000 000")
        self.code.setAccessibleName("Six-digit code from the phone")
        self.code.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.code.hide()
        self.code.textChanged.connect(self.typed)
        self.code.returnPressed.connect(self.confirm)
        self.ok = button("Pair", self.confirm, "primary")
        self.ok.hide()
        self.cancel = button("Cancel", self.reject)
        l = QtWidgets.QVBoxLayout(self)
        l.setContentsMargins(28, 26, 28, 24)
        l.setSpacing(12)
        l.addWidget(self.heading)
        l.addWidget(self.text)
        l.addWidget(self.code)
        l.addSpacing(8)
        l.addWidget(row(QtWidgets.QWidget(), self.cancel, self.ok))
        self.proc = QtCore.QProcess(self)
        self.proc.readyReadStandardOutput.connect(self.read)
        self.proc.finished.connect(self.ended)
        self.proc.errorOccurred.connect(lambda *_: self.fail("pkexec could not be started. Is polkit installed?"))
        self.proc.start("pkexec", [BIN, "pair", "--json"])

    def read(self):
        while self.proc.canReadLine():
            try:
                self.handle(json.loads(bytes(self.proc.readLine().data())))
            except ValueError:
                continue

    def handle(self, m):
        event = m.get("event")
        if event == "waiting":
            self.heading.set("Open IDBeam on your phone")
            extra = f"\n\nNot listed? Enter this address on the phone: {m['number']}" if m.get("number") else ""
            self.text.set(f"Use the same Wi-Fi as this PC, then choose \"{m.get('text')}\"." + extra)
        elif event == "code":
            self.heading.set(f"Type the code shown on {m.get('text')}")
            self.text.set("If the codes do not match, nothing is paired.")
            self.code.show()
            self.ok.show()
            self.ok.setEnabled(False)
            self.code.setFocus()
        elif event == "paired":
            self.paired = True
            self.heading.set(f"Paired with {m.get('text')}")
            self.text.set("Your phone can now approve requests from this PC.")
            self.code.hide()
            self.ok.hide()
            self.cancel.setText("Done")
        else:
            self.fail(m.get("text") or "Pairing failed.")

    def digits(self):
        return re.sub(r"\D", "", self.code.text())

    def typed(self):
        self.ok.setEnabled(len(self.digits()) == 6)

    def confirm(self):
        if len(self.digits()) == 6 and self.ok.isEnabled():
            self.ok.setEnabled(False)
            self.code.setEnabled(False)
            self.proc.write(self.digits().encode() + b"\n")

    def fail(self, why):
        self.heading.set("Not paired")
        self.text.set(why[:1].upper() + why[1:])
        self.code.hide()
        self.ok.hide()
        self.cancel.setText("Close")

    def ended(self, code, _status):
        if self.paired or self.heading.text() == "Not paired":
            return
        err = bytes(self.proc.readAllStandardError().data()).decode(errors="replace").strip()
        self.fail("The password prompt was closed." if code in (126, 127) else err.replace("idbeam: ", "") or "Pairing stopped.")

    def done(self, r):
        for sig in (self.proc.finished, self.proc.errorOccurred):
            sig.disconnect()
        self.proc.closeWriteChannel()  # the root helper ends when we hang up
        self.proc.terminate()
        self.proc.waitForFinished(500)
        super().done(r)


# ---------------------------------------------------------------- setup check

class CheckDialog(QtWidgets.QDialog):
    """Shows `idbeam check` as it runs, ending with a real test request."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Test IDBeam")
        self.setMinimumWidth(520)
        self.heading = Label("Checking…", "heading")
        self.lines = QtWidgets.QVBoxLayout()
        self.lines.setSpacing(10)
        self.close_button = button("Close", self.accept)
        l = QtWidgets.QVBoxLayout(self)
        l.setContentsMargins(28, 26, 28, 24)
        l.setSpacing(16)
        l.addWidget(self.heading)
        l.addLayout(self.lines)
        l.addWidget(row(QtWidgets.QWidget(), self.close_button))
        self.proc = QtCore.QProcess(self)
        self.proc.readyReadStandardOutput.connect(self.read)
        self.proc.finished.connect(self.ended)
        self.proc.errorOccurred.connect(lambda *_: self.heading.set("The check could not start. Is IDBeam installed?", "bad"))
        self.proc.start(BIN, ["check"])

    def read(self):
        while self.proc.canReadLine():
            t = bytes(self.proc.readLine().data()).decode(errors="replace").strip()
            kind, _, text = t.partition(" ")
            if kind in ("ok", "FIX", "note"):
                word, tone = {"ok": ("OK", "good"), "FIX": ("Fix", "bad"), "note": ("Note", "muted")}[kind]
                mark = Label(word, "result", tone, wrap=False)
                mark.setFixedWidth(40)
                line = Label(text.strip())
                self.lines.addWidget(row(mark, line, stretch=1))
                line.ensurePolished()  # measure with the real font
                line.setMinimumHeight(line.heightForWidth(400))
            elif t.startswith("Sending"):
                self.heading.set("Approve the test on your phone")

    def ended(self, code, _status):
        self.read()
        self.heading.set("Everything works" if code == 0 else "Something needs fixing", "good" if code == 0 else "bad")

    def done(self, r):
        for sig in (self.proc.finished, self.proc.errorOccurred):
            sig.disconnect()
        self.proc.kill()
        self.proc.waitForFinished(300)
        super().done(r)


# ---------------------------------------------------------------- window

class Window(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("IDBeam")
        self.resize(980, 680)
        self.setMinimumSize(720, 480)
        self.data = None
        self.history = []
        self.shown = {}
        self.busy = None
        self.agent_on = False
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(2000)
        self.code_proc = None
        self.code = ""
        self.bt_proc = None
        self.bt_names = set()

        self.overview = Page("Overview")
        self.devices = Page("Devices")
        self.activity = Page("Activity")
        self.codes = Page("One-time codes")
        self.rules = Page("Rules")
        self.team = Page("Team and network")
        self.tools = Page("SSH, Git and agents")
        self.settings = Page("Settings")
        self.pages = [self.overview, self.devices, self.activity, self.codes, self.rules, self.team, self.tools, self.settings]
        self.draws = [self.draw_overview, self.draw_devices, self.draw_activity, self.draw_codes, self.draw_rules, self.draw_team,
                      self.draw_tools, self.draw_settings]

        side = QtWidgets.QFrame()
        side.setObjectName("side")
        side.setFixedWidth(212)
        sl = QtWidgets.QVBoxLayout(side)
        sl.setContentsMargins(14, 20, 14, 16)
        sl.setSpacing(2)
        logo = QtWidgets.QLabel()
        logo.setObjectName("logo")
        logo.setAccessibleName("IDBeam")
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pix = QtGui.QPixmap(os.path.join(HERE, "logo.png"))
        ratio = self.devicePixelRatioF()
        pix = pix.scaledToHeight(int(104 * ratio), Qt.TransformationMode.SmoothTransformation)
        pix.setDevicePixelRatio(ratio)
        logo.setPixmap(pix)
        sl.addWidget(logo)
        sl.addSpacing(16)
        self.stack = QtWidgets.QStackedWidget()
        group = QtWidgets.QButtonGroup(self)
        self.nav = []
        for i, (p, short) in enumerate(zip(self.pages, ["Overview", "Devices", "Activity", "Codes", "Rules", "Team", "SSH and agents", "Settings"])):
            b = QtWidgets.QPushButton(short)
            b.setCheckable(True)
            b.setProperty("kind", "nav")
            b.setFocusPolicy(Qt.FocusPolicy.TabFocus)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda _=False, n=i: self.go(n))
            group.addButton(b)
            sl.addWidget(b)
            self.stack.addWidget(p)
            self.nav.append(b)
        self.nav[0].setChecked(True)
        sl.addStretch(1)
        self.version = Label("", "small")
        sl.addWidget(self.version)

        self.notice = Label("", "notice")
        self.notice.hide()
        self.notice_timer = QtCore.QTimer(self)
        self.notice_timer.setSingleShot(True)
        self.notice_timer.timeout.connect(self.notice.hide)

        main = QtWidgets.QWidget()
        ml = QtWidgets.QVBoxLayout(main)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.setSpacing(0)
        ml.addWidget(self.notice)
        ml.addWidget(self.stack, 1)
        root = QtWidgets.QWidget()
        rl = QtWidgets.QHBoxLayout(root)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(0)
        rl.addWidget(side)
        rl.addWidget(main, 1)
        self.setCentralWidget(root)

        hints = QtGui.QGuiApplication.styleHints()
        if hasattr(hints, "colorSchemeChanged"):
            hints.colorSchemeChanged.connect(lambda *_: self.paint())
        self.paint()
        self.tray = None
        self.newest = None  # time of the last event already seen
        if QtWidgets.QSystemTrayIcon.isSystemTrayAvailable():
            self.make_tray()
        self.check_agent()
        self.refresh()

    # ---- tray

    def make_tray(self):
        self.icon = QtGui.QIcon(os.path.join(HERE, "icon.png"))
        self.icon_off = QtGui.QIcon(self.icon.pixmap(64, 64, QtGui.QIcon.Mode.Disabled))
        self.tray = QtWidgets.QSystemTrayIcon(self.icon, self)
        menu = QtWidgets.QMenu(self)
        self.tray_status = menu.addAction("")
        self.tray_status.setEnabled(False)
        menu.addSeparator()
        menu.addAction("Open IDBeam").triggered.connect(lambda *_: self.open_window())
        menu.addAction("Quit").triggered.connect(lambda *_: QtWidgets.QApplication.instance().quit())
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda why: self.open_window() if why == QtWidgets.QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.messageClicked.connect(lambda *_: (self.open_window(), self.go(self.pages.index(self.activity))))
        self.tray.show()

    def open_window(self):
        self.show()
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.raise_()
        self.activateWindow()
        self.refresh()

    def closeEvent(self, event):
        if self.tray:  # keep watching for alerts
            event.ignore()
            self.hide()
        else:
            super().closeEvent(event)

    def update_tray(self):
        online = [x["name"] for x in (self.data or {}).get("devices", []) if x["online"]]
        if self.data is None:
            text = "The service is not running"
        elif self.data["paused_seconds"]:
            text = "Requests are paused"
        elif online:
            via = next(x["via"] for x in self.data["devices"] if x["online"])
            text = f"{online[0]} is connected" + (" over Bluetooth" if via == "bluetooth" else "")
        else:
            text = "No phone connected"
        self.tray_status.setText(text)
        self.tray.setToolTip("IDBeam: " + text)
        self.tray.setIcon(self.icon if online else self.icon_off)

    def alert_new(self):
        """Speaks up about events that need a look, once each."""
        newest = self.history[0].get("time", "") if self.history else ""
        if self.newest is None:
            self.newest = newest
            return
        for h in reversed(self.history):
            if h.get("time", "") <= self.newest:
                continue
            what, result, tone = describe(h)
            if tone == "bad" or h.get("event") in ("pair", "watch_added") and h.get("result") == "ok":
                self.tray.showMessage("IDBeam", f"{what}: {result.lower()}", self.icon, 15000)
        self.newest = max(newest, self.newest)

    # ---- data

    def go(self, n):
        self.nav[n].setChecked(True)
        self.stack.setCurrentIndex(n)
        self.check_agent()
        self.refresh()

    def look_for_bluetooth(self):
        """Asks the system which devices are connected by Bluetooth. Only for display."""
        if self.bt_proc:
            return
        p = self.bt_proc = QtCore.QProcess(self)

        def ended(*_):
            if self.bt_proc is not p:
                return
            self.bt_names = bluetooth_names(bytes(p.readAllStandardOutput().data()).decode(errors="replace"))
            self.bt_proc = None
            p.deleteLater()

        p.finished.connect(ended)
        p.errorOccurred.connect(ended)
        p.start("busctl", ["--system", "--json=short", "--auto-start=no", "--timeout=3", "call", "org.bluez", "/",
                           "org.freedesktop.DBus.ObjectManager", "GetManagedObjects"])

    def refresh(self):
        self.look_for_bluetooth()
        r = query("overview")
        self.data = r.get("overview") if r and r.get("ok") else None
        h = query("history") if self.data else None
        self.history = list(reversed((h or {}).get("history") or []))
        if self.tray:
            self.update_tray()
            if self.data:
                self.alert_new()
        self.timer.setInterval(2000 if self.isVisible() else 5000)
        if not self.isVisible() and self.shown:
            return
        n = self.stack.currentIndex()
        # Seconds tick constantly, so compare whole minutes to avoid needless redraws.
        d = dict(self.data or {})
        if d:
            d["grants"] = [(g["command"], g["script"], g["seconds"] // 60) for g in d["grants"]]
            d["paused_seconds"] = d["paused_seconds"] // 60
        d.pop("state", None)
        d["bt"] = sorted(self.bt_names)
        key = json.dumps([d, self.history if n in (0, 2) else 0, self.agent_on, bool(self.busy)], sort_keys=True)
        if self.shown.get(n) == key or QtWidgets.QApplication.activePopupWidget():
            return
        focus = QtWidgets.QApplication.focusWidget()
        if isinstance(focus, QtWidgets.QLineEdit) and self.isAncestorOf(focus) and focus.text():
            return  # do not wipe what is being typed
        self.shown[n] = key
        if self.data is None:
            self.draw_offline(self.pages[n])
        else:
            self.version.set(f"{self.data['host']}\nVersion {self.data['version']}")
            self.draws[n]()

    def check_agent(self):
        r = user_service("is-active")
        self.agent_on = bool(r and r.returncode == 0)

    # ---- actions

    def say(self, text, tone="good"):
        self.notice.set(text, tone)
        self.notice.show()
        self.notice_timer.start(7000)

    def admin(self, args, done_text):
        """Runs one idbeam command as root, after the system asks for a password."""
        if self.busy:
            return
        p = QtCore.QProcess(self)
        self.busy = p

        def ended(code, _status):
            self.busy = None
            err = bytes(p.readAllStandardError().data()).decode(errors="replace").strip().replace("idbeam: ", "")
            if code == 0:
                self.say(done_text)
            elif code in (126, 127):
                self.say("Nothing was changed: the password prompt was closed.", "warn")
            else:
                self.say(err[:1].upper() + err[1:] or "That did not work.", "bad")
            self.shown.clear()
            self.refresh()

        def broken(_error):
            if self.busy is p and p.state() == QtCore.QProcess.ProcessState.NotRunning:
                self.busy = None
                self.say("pkexec could not be started. Is polkit installed?", "bad")

        p.finished.connect(ended)
        p.errorOccurred.connect(broken)
        p.start("pkexec", [BIN, *args])

    def confirm(self, title, text, action):
        m = QtWidgets.QMessageBox(self)
        m.setWindowTitle("IDBeam")
        m.setText(title)
        m.setInformativeText(text)
        yes = m.addButton(action, QtWidgets.QMessageBox.ButtonRole.DestructiveRole)
        m.addButton("Cancel", QtWidgets.QMessageBox.ButtonRole.RejectRole)
        m.exec()
        return m.clickedButton() is yes

    def pair(self):
        PairDialog(self).exec()
        self.shown.clear()
        self.refresh()

    def copy(self, text, what):
        QtWidgets.QApplication.clipboard().setText(text)
        self.say(f"{what} copied.")

    def output_of(self, *args):
        try:
            r = subprocess.run([BIN, *args], capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return r.stdout.strip() if r.returncode == 0 else ""

    # ---- pages

    def draw_offline(self, page):
        page.fill(Panel(stack(
            Label("The IDBeam service is not running", "heading"),
            Label("sudo still works with your password. Start the service with:", "muted"),
            Label("sudo systemctl start idbeam", "code"), gap=8)))

    def draw_overview(self):
        d = self.data
        online = [x for x in d["devices"] if x["online"]]
        items = []
        if not d["devices"]:
            state = stack(Label("Pair your phone to begin", "headline"),
                          Label("After that, a fingerprint can stand in for your password.", "muted"),
                          row(button("Pair a phone", self.pair, "primary"), stretch=None), gap=10)
        elif d["paused_seconds"]:
            state = stack(Label("Requests are paused", "headline", "bad"),
                          Label("You reported one you did not make. sudo uses your password until this ends in "
                                f"{d['paused_seconds'] // 60 + 1} min. Check what is running before you resume.", "muted"),
                          row(button("Resume now", lambda: self.admin(["unblock"], "Requests are on again.")), stretch=None), gap=10)
        elif not d["protected"]:
            state = stack(Label("sudo is not using IDBeam yet", "headline", "warn"),
                          Label("Turn it on to approve sudo from your phone. Your password keeps working, and "
                                "every sudo will ask, because earlier approvals are no longer reused.", "muted"),
                          row(button("Use IDBeam for sudo", self.enable, "primary"), stretch=None), gap=10)
        elif online:
            state = stack(Label("Ready to approve", "headline", "good"),
                          Label(f"sudo asks {online[0]['name']}. Press Enter at the prompt to use your password instead.", "muted"),
                          row(button("Test it now", self.check), stretch=None), gap=10)
        else:
            state = stack(Label("Your phone is not connected", "headline", "warn"),
                          Label("sudo uses your password until it is back. Check that the phone is on this Wi-Fi and open IDBeam on it.", "muted"),
                          row(button("Find out why", self.check), stretch=None), gap=10)
        items.append(state)

        if d["devices"]:
            p = Panel()
            for x in d["devices"]:
                text, tone = route(x, self.bt_names)
                p.add(row(Label(x["name"]), Label(text, "result", tone, wrap=False)))
            items += [10, p]

        if d["grants"]:
            p = Panel()
            for g in d["grants"]:
                p.add(row(Label(("Whole script: " if g["script"] else "") + g["command"], "mono"), Label(f"{g['seconds'] // 60 + 1} min left", "muted", wrap=False)))
            items += [10, row(Label("Allowed without asking", "heading"), button("End now", self.clear_timers)), p]

        items += [10, Label("Recent activity", "heading")]
        if self.history:
            p = Panel()
            for h in self.history[:5]:
                p.add(self.history_row(h))
            items.append(p)
        else:
            items.append(Label("Nothing yet. Requests you approve or deny appear here.", "muted"))
        self.overview.fill(*items)

    def check(self):
        CheckDialog(self).exec()
        self.refresh()

    def enable(self):
        if self.confirm("Use IDBeam for sudo?",
                        "First open a terminal and run \"sudo -s\". Keep it open until you have tested, so you can "
                        "always undo this. Your password will still work.", "Turn on"):
            self.admin(["enable"], "sudo now asks your phone. Test it in a new terminal: sudo true")

    def clear_timers(self):
        query("clear-grants")
        self.say("Timed approvals ended.")
        self.refresh()

    def history_row(self, h):
        what, result, tone = describe(h)
        when = h.get("time", "")
        try:
            t = datetime.fromisoformat(when)
            when = t.strftime("%H:%M" if t.date() == datetime.now().date() else "%d %b, %H:%M")
        except ValueError:
            pass
        detail = [when]
        if h.get("program") and h.get("event") != "desktop":
            detail.append("asked by " + h["program"])
        if h.get("cwd") and h.get("event") == "sudo":
            detail.append("in " + h["cwd"])
        if h.get("device") and h.get("event") not in ("pair", "revoke", "auto_lock"):
            detail.append("on " + h["device"])
        name = Label(what, "mono" if h.get("event") in ("sudo", "ask") else "body")
        return row(stack(name, Label("  ·  ".join(detail), "small")), Label(result, "result", tone))

    def draw_devices(self):
        p = Panel()
        for x in self.data["devices"]:
            text, tone = route(x, self.bt_names)
            t = Label(text, "small", tone)
            p.add(row(stack(Label(x["name"], "heading"), t),
                      button("Remove", lambda x=x: self.remove(x), "danger")))
            if x["watch"]:
                p.add(row(stack(Label(x["watch"], "heading"), Label(f"Watch, through {x['name']}", "small")),
                          button("Remove", lambda x=x: self.remove_watch(x), "danger")))
        if self.data["devices"]:
            items = [p]
            if not any(x["watch"] for x in self.data["devices"]):
                items.append(Label("To add a watch, open this PC in IDBeam on the phone and tap \"Add watch\".", "muted"))
        else:
            items = [Label("No phone is paired with your account on this PC.", "muted")]
        if len(self.data["devices"]) == 1:
            items.append(Label("A second phone is a good backup, above all if you use the phone's SSH key.", "muted"))
        self.devices.fill(*items, row(button("Pair a phone", self.pair, "primary"), stretch=None))

    def remove(self, x):
        if self.confirm(f"Remove {x['name']}?", "It can no longer approve anything on this PC, and neither can its "
                        "watch. Servers and Git hosts that know its SSH key keep it until you delete it there.", "Remove"):
            self.admin(["revoke", x["id"]], f"{x['name']} was removed.")

    def remove_watch(self, x):
        if self.confirm(f"Remove {x['watch']}?", "The phone stays paired.", "Remove"):
            self.admin(["revoke-watch", x["id"]], "The watch was removed.")

    def draw_activity(self):
        if not self.history:
            self.activity.fill(Label("Nothing yet. Requests you approve or deny appear here.", "muted"))
            return
        p = Panel()
        for h in self.history[:100]:
            p.add(self.history_row(h))
        self.activity.fill(Label("The last 100 events for your account.", "muted"), p)

    # ---- one-time codes

    def draw_codes(self):
        items = [Label("Your phone keeps the codes for your two-step sign-ins. Ask for one here, approve it with your "
                       "fingerprint, and it lands on this PC's clipboard for 30 seconds.", "muted")]
        if not any(x["online"] for x in self.data["devices"]):
            items.append(Label("Your phone is not connected.", "body", "warn"))
        elif self.code_proc:
            items.append(Panel(row(Label("Choose the code on your phone…"), button("Cancel", self.stop_code))))
        else:
            items.append(Panel(self.adder("Website, or leave empty to choose on the phone", "Get code", self.get_code, True)))
        if self.code:
            items.append(Panel(row(stack(Label("Copied", "small", "good"), Label(self.code, "headline")))))
        items += [8, Label("In a terminal", "heading"), Label("idbeam otp github", "code")]
        self.codes.fill(*items)

    def get_code(self, name):
        p = QtCore.QProcess(self)
        self.code_proc, self.code = p, ""

        def ended(code, _status):
            self.code_proc = None
            out = bytes(p.readAllStandardOutput().data()).decode().strip()
            if code == 0 and out.isdigit():
                self.code = out
                QtWidgets.QApplication.clipboard().setText(out)
                QtCore.QTimer.singleShot(30000, lambda: self.forget_code(out))
            else:
                err = bytes(p.readAllStandardError().data()).decode(errors="replace").strip().split("idbeam: ")[-1]
                self.say(err[:1].upper() + err[1:] or "No code was sent.", "warn")
            self.redraw()

        p.finished.connect(ended)
        p.start(BIN, ["otp", *([name] if name else [])])
        self.redraw()

    def stop_code(self):
        if self.code_proc:
            self.code_proc.terminate()

    def forget_code(self, code):
        if self.code == code:
            self.code = ""
        if QtWidgets.QApplication.clipboard().text() == code:
            QtWidgets.QApplication.clipboard().clear()
        self.redraw()

    def redraw(self):
        self.shown.clear()
        self.refresh()

    def adder(self, hint, text, action, empty_ok=False):
        e = QtWidgets.QLineEdit()
        e.setPlaceholderText(hint)
        e.setAccessibleName(hint)

        def go():
            if e.text().strip() or empty_ok:
                value = e.text().strip()
                e.clear()
                action(value)
        e.returnPressed.connect(go)
        return row(e, button(text, go))

    def draw_rules(self):
        c = self.data["config"]
        watch = Panel()
        for cmd in c["watch_commands"] or []:
            watch.add(row(Label("sudo " + " ".join(cmd), "mono"),
                          button("Remove", lambda cmd=cmd: self.admin(["watch-deny", "--", *cmd], "The watch can no longer approve that."), "danger")))
        watch.add(self.adder("Exact command, without sudo", "Allow on watch",
                             lambda v: self.admin(["watch-allow", "--", *v.split()], "The watch can now approve that.")))
        decoys = Panel()
        for name in self.data["decoys"]:
            decoys.add(row(Label(name, "mono"),
                           button("Remove", lambda n=name: self.admin(["decoy", "remove", n], "The decoy was removed."), "danger")))
        decoys.add(self.adder("Tempting name, like show-passwords", "Add decoy",
                              lambda v: self.admin(["decoy", "add", v], "The decoy is ready. Run it once to see the alert.")))
        self.rules.fill(
            Label("Commands your watch may approve", "heading"),
            Label("Only these exact commands. Everything else needs the phone, and shells or commands that could take over the PC are refused here.", "muted"),
            watch, 14,
            Label("Decoy commands", "heading"),
            Label("Fake commands that do nothing except alert your phone. Someone exploring your account is likely to try one.", "muted"),
            decoys)

    def draw_team(self):
        d, c = self.data, self.data["config"]
        mine, team = c.get("addresses") or [], d.get("team")
        put = lambda key, items, empty: self.admin(["set", key, ",".join(items) or empty], "Saved.")
        addresses = Panel()
        for a in d.get("addresses") or []:
            if a in mine:
                addresses.add(row(stack(Label(a, "mono"), Label("Added by you", "small")),
                                  button("Remove", lambda a=a: put("addresses", [x for x in mine if x != a], "none"), "danger")))
            else:
                addresses.add(row(Label(a, "mono"), Label("Found on this PC", "small", wrap=False)))
        addresses.add(self.adder("VPN address or name, like pc.company.example", "Add",
                                 lambda v: put("addresses", [*mine, v], "none")))
        allowed, own = d.get("allow_from") or [], c.get("allow_from") or []
        networks = Panel()
        if not allowed:
            networks.add(Label("Any network that reaches this PC", "muted"))
        for n in allowed:
            networks.add(row(Label(n, "mono"), button("Remove", lambda n=n: put("allow_from", [x for x in own if x != n], "any"), "danger")
                             if allowed == own else Label("Set by your team", "small", wrap=False)))
        if allowed == own:
            networks.add(self.adder("Network, like 10.8.0.0/24", "Allow only this", lambda v: put("allow_from", [*own, v], "any")))
        items = [Label("Where phones find this PC", "heading"),
                 Label("Paired phones learn these by themselves and use whichever answers, at home or over a VPN.", "muted"), addresses, 14,
                 Label("Where phones may connect from", "heading"),
                 Label("If you limit this, include your home or office network too, not only the VPN.", "muted"), networks, 14,
                 Label("Commands that need two people", "heading")]
        if not team:
            items += [Label("No team rules on this PC. An administrator can add them. For a policy to start from, run:", "muted"),
                      Label("idbeam team example", "code")]
        else:
            items.append(Label(f"{team['name'] or 'Team policy'}, version {team['version']}. A password cannot replace the second person.", "muted"))
            if team["emergency"]:
                items.append(Label("Emergency access is open: you may use sudo alone for now.", "body", "warn"))
            p = Panel()
            for r in team["rules"]:
                n = team["online"].get(r["approvers"], 0)
                p.add(row(stack(Label(r["name"]), Label(", ".join(r["commands"]), "mono")),
                          Label(f"{n} of {r['approvers']} connected" if n else f"Nobody in {r['approvers']} connected", "result",
                                "good" if n else "warn", wrap=False)))
            items.append(p if team["rules"] else Label("None of them apply to your account here.", "muted"))
        who, long = QtWidgets.QLineEdit(), QtWidgets.QComboBox()
        who.setPlaceholderText("Account name on this PC")
        who.setAccessibleName("Account name")
        long.setAccessibleName("How long")
        for value, text in (("15m", "15 minutes"), ("30m", "30 minutes"), ("1h", "1 hour"), ("4h", "4 hours")):
            long.addItem(text, value)

        def grant():
            name = who.text().strip()
            if name and self.confirm(f"Let {name} use sudo?", f"{name} can run anything as root for {long.currentText()}. "
                                     "It ends by itself, but a root shell opened before then stays open.", "Allow"):
                self.admin(["access", "grant", name, long.currentData()], f"{name} may use sudo for {long.currentText()}.")
        items += [14, Label("Access for a limited time", "heading"),
                  Label("Lets another account use sudo here. To see or end it: sudo idbeam access list", "muted"),
                  Panel(row(who, long, button("Allow", grant)))]
        self.team.fill(*items)

    def draw_tools(self):
        has_phone = bool(self.data["devices"])
        toggle = button("Turn off" if self.agent_on else "Turn on", self.toggle_agent, "plain" if self.agent_on else "primary")
        toggle.setEnabled(has_phone or self.agent_on)
        ssh = Panel(row(stack(Label("SSH agent", "heading"),
                              Label("On. Your phone signs each login." if self.agent_on else "Off", "small", "good" if self.agent_on else "muted")), toggle))
        key = button("Copy", self.copy_key)
        key.setEnabled(has_phone)
        ssh.add(row(stack(Label("Public key"), Label("Add it to servers, GitHub or GitLab. The private half never leaves the phone.", "small")), key))
        ssh.add(row(stack(Label("~/.ssh/config"), Label("Paste these lines at the end, so that ssh asks IDBeam for keys.", "small")),
                    button("Copy", lambda: self.copy("Host *\n    IdentityAgent ${XDG_RUNTIME_DIR}/idbeam-ssh.sock\n", "SSH settings"))))
        git_button = button("Copy commands", self.copy_git)
        git_button.setEnabled(has_phone)
        git = Panel(row(stack(Label("Sign commits with your phone"),
                              Label("Paste the commands into a terminal. They replace your current Git signing settings.", "small")), git_button))
        hook = json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": BIN + " claude-hook", "timeout": 130}]}]}}, indent=2)
        agents = Panel(
            row(stack(Label("Claude Code"),
                      Label("Risky commands ask your phone or watch. Merge this into ~/.claude/settings.json.", "small")),
                button("Copy", lambda: self.copy(hook, "Hook settings"))),
            stack(Label("Any script or agent"), Label("idbeam run --title \"Deploy\" -- ./deploy.sh", "code"), gap=8))
        self.tools.fill(
            *([] if has_phone else [Label("Pair a phone first. Its key is used for all of this.", "muted")]),
            Label("SSH", "heading"), ssh, 14, Label("Git", "heading"), git, 14,
            Label("Scripts and AI agents", "heading"),
            Label("This adds a question before risky steps. It is a convenience, not a sandbox: a program already running as you can avoid it.", "muted"),
            agents)

    def toggle_agent(self):
        r = user_service("disable" if self.agent_on else "enable", "--now")
        self.check_agent()
        if r is None or r.returncode:
            self.say("The SSH agent service could not be changed. Is IDBeam installed with install.sh?", "bad")
        self.shown.clear()
        self.refresh()

    def copy_key(self):
        t = self.output_of("ssh-key")
        self.copy(t + "\n", "Public key") if t else self.say("The key could not be read.", "bad")

    def copy_git(self):
        t = self.output_of("git-setup")
        self.copy(t + "\n", "Git commands") if t else self.say("The key could not be read.", "bad")

    def choice(self, options, current, on_change, name):
        c = QtWidgets.QComboBox()
        c.setAccessibleName(name)
        for value, text in options:
            c.addItem(text, value)
        c.setCurrentIndex(max(0, c.findData(current)))
        c.activated.connect(lambda i: c.itemData(i) != current and on_change(str(c.itemData(i))))
        return c

    def draw_settings(self):
        c = self.data["config"]
        put = lambda k: lambda v: self.admin(["set", k, v], "Saved.")
        walk = (("bluetooth", "Locks when your phone goes out of Bluetooth range, often 10 metres or more, usually within "
                              "a minute. It never unlocks by itself.") if c["walk_lock"] else
                ("network", "Locks up to 2 minutes after the phone leaves the Wi-Fi. A Wi-Fi outage also locks the PC.")
                if c["auto_lock"] else ("off", "Your phone tells the PC when you have left."))
        times = sorted({15, 30, 45, 60, 90, 120, c["timeout_seconds"]})
        limits = sorted({0, 5, 15, 30, 60, 120, c["script_minutes"]})
        p = Panel(
            row(stack(Label("Number from the terminal"), Label("Typing it on the phone proves you started the command.", "small")),
                self.choice([("sensitive", "Risky commands"), ("always", "Every command"), ("never", "Never")],
                            c["number_match"], put("number_match"), "Number from the terminal")),
            row(stack(Label("Allow whole scripts"), Label("One approval covers every sudo command in a script, until it ends or this time is up.", "small")),
                self.choice([(m, f"Up to {m} minutes" if m else "Never") for m in limits], c["script_minutes"],
                            put("script_minutes"), "Allow whole scripts")),
            row(stack(Label("Time to answer"), Label("After this, sudo asks for your password.", "small")),
                self.choice([(t, f"{t} seconds") for t in times], c["timeout_seconds"], put("timeout_seconds"), "Time to answer")),
            row(stack(Label("Bluetooth"), self.bluetooth_label(c)),
                self.choice([("off", "Off"), ("on", "On")], "on" if c["bluetooth"] else "off", put("bluetooth"), "Bluetooth")),
            row(stack(Label("Lock when you walk away"), Label(walk[1], "small")),
                self.choice([("off", "Off"), ("bluetooth", "By Bluetooth"), ("network", "By Wi-Fi")], walk[0], put("walk_away"),
                            "Lock when you walk away")))
        items = [p]
        if self.data["protected"]:
            items += [14, Panel(row(stack(Label("sudo uses IDBeam"), Label("Turning this off restores the normal password prompt.", "small")),
                                    button("Turn off", self.disable, "danger")))]
        desktop = self.data["desktop"]
        items += [14, Panel(row(
            stack(Label("Desktop password prompts"),
                  Label("On. They ask your phone first." if desktop else
                        "Let your phone approve the password windows that programs open, such as when you install software. "
                        "The phone shows what the program asks for.", "small", "good" if desktop else None)),
            button("Turn off", lambda: self.admin(["disable", "desktop"], "Desktop prompts ask for your password again."), "danger")
            if desktop else
            button("Turn on", lambda: self.admin(["enable", "desktop"], "Desktop prompts now ask your phone first."))))]
        if self.tray:
            auto = os.path.exists(AUTOSTART)
            items += [14, Panel(row(
                stack(Label("Start with the desktop"), Label("Stays in the tray, and shows a message if something needs a look.", "small")),
                button("Turn off" if auto else "Turn on", self.toggle_autostart)))]
        items += [14, Panel(row(
            stack(Label("Something not working?"), Label("Copies technical details without commands, names, addresses or codes.", "small")),
            button("Copy diagnostics", self.copy_diagnostics)))]
        self.settings.fill(*items)

    def toggle_autostart(self):
        try:
            if os.path.exists(AUTOSTART):
                os.remove(AUTOSTART)
            else:
                os.makedirs(os.path.dirname(AUTOSTART), exist_ok=True)
                with open(AUTOSTART, "w") as f:
                    f.write(f"[Desktop Entry]\nType=Application\nName=IDBeam\nIcon=idbeam\nExec={BIN}-desktop --tray\n")
        except OSError as e:
            self.say(f"That could not be changed: {e.strerror}", "bad")
        self.redraw()

    def copy_diagnostics(self):
        t = self.output_of("diagnostics")
        self.copy(t + "\n", "Diagnostics") if t else self.say("The details could not be collected.", "bad")

    def bluetooth_label(self, c):
        if not c["bluetooth"]:
            return Label("Lets your phone work without a shared Wi-Fi.", "small")
        problem = self.data["bluetooth_problem"]
        if problem:
            return Label(problem[:1].upper() + problem[1:] + ".", "small", "bad")
        return Label("Ready. Your phone uses it when there is no shared Wi-Fi.", "small", "good")

    def disable(self):
        if self.confirm("Stop using IDBeam for sudo?", "sudo asks for your password again. Your phone stays paired.", "Turn off"):
            self.admin(["disable"], "sudo asks for your password again.")

    # ---- look

    def paint(self):
        hints = QtGui.QGuiApplication.styleHints()
        dark = hasattr(hints, "colorScheme") and hints.colorScheme() == Qt.ColorScheme.Dark
        c = DARK if dark else LIGHT
        QtWidgets.QApplication.instance().setStyleSheet("""
* { font-size: 14px; color: %(text)s; }
QMainWindow, QDialog, QMessageBox, QStackedWidget, QScrollArea, #page { background: %(bg)s; }
#side { background: %(panel)s; border-right: 1px solid %(line)s; }
#logo { background: #FFFFFF; border-radius: 12px; padding: 8px; }
#panel { background: %(panel)s; border: 1px solid %(line)s; border-radius: 10px; }
#line { background: %(line)s; border: none; margin: 0 18px; }
QLabel[role="title"] { font-size: 15px; font-weight: 600; color: %(muted)s; }
QLabel[role="headline"] { font-size: 28px; font-weight: 600; }
QLabel[role="heading"] { font-size: 15px; font-weight: 600; }
QLabel[role="muted"] { color: %(muted)s; }
QLabel[role="small"] { font-size: 13px; color: %(muted)s; }
QLabel[role="result"] { font-size: 13px; }
QLabel[role="mono"], QLabel[role="code"] { font-family: "Hack", "JetBrains Mono", "Noto Sans Mono", "DejaVu Sans Mono", monospace; font-size: 13px; }
QLabel[role="code"] { background: %(hover)s; border-radius: 6px; padding: 8px 10px; }
QLabel[role="notice"] { background: %(panel)s; border-bottom: 1px solid %(line)s; padding: 12px 36px; font-weight: 600; }
QLabel[tone="good"] { color: %(good)s; }
QLabel[tone="warn"] { color: %(warn)s; }
QLabel[tone="bad"] { color: %(bad)s; }
QLabel[tone="muted"] { color: %(muted)s; }
QPushButton { background: %(panel)s; border: 1px solid %(line)s; border-radius: 7px; padding: 7px 14px; min-height: 20px; }
QPushButton:hover { background: %(hover)s; }
QPushButton:focus, QLineEdit:focus, QComboBox:focus { border: 2px solid %(blue)s; }
QPushButton:disabled { color: %(muted)s; background: %(bg)s; }
QPushButton[kind="primary"] { background: %(blue)s; border-color: %(blue)s; color: %(blue_text)s; font-weight: 600; }
QPushButton[kind="primary"]:focus { border: 2px solid %(text)s; }
QPushButton[kind="primary"]:disabled { background: %(line)s; border-color: %(line)s; color: %(muted)s; }
QPushButton[kind="danger"] { color: %(bad)s; }
QPushButton[kind="nav"] { text-align: left; border: 2px solid transparent; background: transparent; padding: 8px 12px; }
QPushButton[kind="nav"]:hover { background: %(hover)s; }
QPushButton[kind="nav"]:checked { background: %(hover)s; font-weight: 600; }
QPushButton[kind="nav"]:focus { border: 2px solid %(blue)s; }
QLineEdit, QComboBox { background: %(field)s; border: 1px solid %(line)s; border-radius: 7px; padding: 7px 10px; min-height: 20px; }
QComboBox { min-width: 140px; }
QComboBox::drop-down { border: none; width: 28px; }
QComboBox::down-arrow { image: url("%(chevron)s"); width: 12px; height: 12px; }
QComboBox QAbstractItemView { background: %(panel)s; selection-background-color: %(hover)s; selection-color: %(text)s; }
#code { font-size: 30px; font-weight: 600; letter-spacing: 6px; padding: 10px; min-height: 44px; }
QScrollBar:vertical { background: transparent; width: 10px; }
QScrollBar::handle:vertical { background: %(line)s; border-radius: 5px; min-height: 30px; }
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page { background: none; height: 0; }
""" % dict(c, chevron=os.path.join(HERE, "chevron.png").replace("\\", "/")))


def main():
    if os.geteuid() == 0:
        sys.exit("Run IDBeam as yourself, without sudo. It asks for your password when it needs to.")
    app = QtWidgets.QApplication(sys.argv)
    app.setApplicationName("IDBeam")
    app.setDesktopFileName("idbeam")
    app.setStyle("Fusion")
    app.setWindowIcon(QtGui.QIcon(os.path.join(HERE, "icon.png")))
    # A second start only brings the first window to the front.
    name = f"idbeam-{os.getuid()}"
    other = QtNetwork.QLocalSocket()
    other.connectToServer(name)
    if other.waitForConnected(300):
        sys.exit(0)
    QtNetwork.QLocalServer.removeServer(name)
    server = QtNetwork.QLocalServer()
    server.setSocketOptions(QtNetwork.QLocalServer.SocketOption.UserAccessOption)
    server.listen(name)
    w = Window()
    server.newConnection.connect(lambda: (server.nextPendingConnection().close(), w.open_window()))
    if w.tray:
        app.setQuitOnLastWindowClosed(False)
    if not (w.tray and "--tray" in sys.argv):
        w.show()
        w.refresh()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
