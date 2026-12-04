"""Apple apps (Notes, Mail, Calendar, Reminders, Contacts, Messages) + Beeper + permissions check.

JXA scripts get their inputs through argv (never string-interpolated), and print JSON.
"""
from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

from . import state

JXA: dict[str, str] = {
"notes": r"""
function run(a){const [action,query,title,body,folder,limit]=a;const N=Application('Notes');const lim=+limit||20;
if(action==='folders')return JSON.stringify(N.folders().map(f=>({name:f.name(),count:f.notes.length})));
if(action==='create'){const f=folder?N.folders.byName(folder):N.defaultAccount().defaultFolder();
 const n=N.Note({name:title,body:body});f.notes.push(n);return JSON.stringify({created:title,id:n.id()});}
if(action==='append'){const n=N.notes.whose({name:title})()[0];if(!n)throw new Error('no note '+title);
 n.body=n.body()+'<div>'+body+'</div>';return JSON.stringify({appended:title});}
if(action==='read'){const n=N.notes.whose({name:title})()[0];if(!n)throw new Error('no note '+title);
 return JSON.stringify({name:n.name(),folder:n.container().name(),modified:n.modificationDate(),text:n.plaintext().slice(0,30000)});}
let ns=query?N.notes.whose({_or:[{name:{_contains:query}},{plaintext:{_contains:query}}]})():N.notes();
ns=ns.slice(0,lim);return JSON.stringify(ns.map(n=>({name:n.name(),modified:n.modificationDate(),snippet:n.plaintext().slice(0,200)})));}
""",
"mail": r"""
function run(a){const [action,mailbox,query,limit,to,subject,body,send]=a;const M=Application('Mail');const lim=+limit||15;
if(action==='accounts')return JSON.stringify(M.accounts().map(x=>({name:x.name(),emails:x.emailAddresses()})));
if(action==='draft'||action==='send'){const m=M.OutgoingMessage({subject:subject,content:body,visible:action!=='send'});
 M.outgoingMessages.push(m);to.split(',').map(s=>s.trim()).filter(Boolean).forEach(t=>m.toRecipients.push(M.Recipient({address:t})));
 if(action==='send'){m.send();return JSON.stringify({sent:true,to,subject});}return JSON.stringify({draft:true,to,subject});}
const box=M.inbox.messages;
// Bulk property fetches (one AppleEvent each) + local filtering: far faster than whose() on big inboxes.
const dates=box.dateReceived(),reads=box.readStatus();let subs=null,snds=null;
if(query){subs=box.subject();snds=box.sender();}const q=(query||'').toLowerCase();
let idx=[];for(let i=0;i<dates.length;i++){if(action==='unread'&&reads[i])continue;
 if(q&&!(String(subs[i]).toLowerCase().includes(q)||String(snds[i]).toLowerCase().includes(q)))continue;idx.push(i);}
idx.sort((x,y)=>dates[y]-dates[x]);const out=[];
idx.slice(0,lim).forEach(i=>{const m=box[i];const o={id:m.id(),date:dates[i],from:m.sender(),subject:m.subject(),read:reads[i]};
 if(action==='read')o.body=m.content().slice(0,20000);out.push(o);});
return JSON.stringify(out);}
""",
"calendar": r"""
function run(a){const [action,days,title,start,end,cal,notes]=a;const C=Application('Calendar');
if(action==='calendars')return JSON.stringify(C.calendars().map(c=>c.name()));
if(action==='create'){const c=cal?C.calendars.byName(cal):C.calendars()[0];
 const e=C.Event({summary:title,startDate:new Date(start),endDate:new Date(end||new Date(new Date(start).getTime()+3600e3)),description:notes||''});
 c.events.push(e);return JSON.stringify({created:title,calendar:c.name()});}
const from=new Date();from.setHours(0,0,0,0);const to=new Date(from.getTime()+(+days||1)*864e5);const out=[];
const errs=[];C.calendars().forEach(c=>{try{c.events.whose({_and:[{endDate:{_greaterThan:from}},{startDate:{_lessThan:to}}]})().forEach(e=>
 out.push({calendar:c.name(),title:e.summary(),start:e.startDate(),end:e.endDate(),location:e.location()}))}catch(x){errs.push(c.name()+': '+x)}});
out.sort((x,y)=>new Date(x.start)-new Date(y.start));return JSON.stringify(errs.length?{events:out,errors:errs,note:'recurring events show only their first occurrence'}:out);}
""",
"reminders": r"""
function run(a){const [action,list,title,due,notes]=a;const R=Application('Reminders');
// Bulk property reads per list (whose() on completed is very slow with many done reminders).
const openOf=l=>{const n=l.reminders.name(),c=l.reminders.completed(),d=l.reminders.dueDate();const o=[];
 for(let i=0;i<n.length;i++)if(!c[i])o.push({list:l.name(),title:n[i],due:d[i]});return o;};
if(action==='lists')return JSON.stringify(R.lists().map(l=>({name:l.name(),open:openOf(l).length})));
if(action==='add'){const l=list?R.lists.byName(list):R.defaultList();const p={name:title};if(notes)p.body=notes;if(due)p.dueDate=new Date(due);
 const r=R.Reminder(p);l.reminders.push(r);return JSON.stringify({added:title,list:l.name()});}
if(action==='complete'){const ls=R.lists();for(const l of ls){const n=l.reminders.name(),c=l.reminders.completed();
 for(let i=0;i<n.length;i++)if(n[i]===title&&!c[i]){l.reminders[i].completed=true;return JSON.stringify({completed:title,list:l.name()});}}
 throw new Error('no open reminder '+title);}
const ls=list?[R.lists.byName(list)]:R.lists();let out=[];ls.forEach(l=>{out=out.concat(openOf(l))});
return JSON.stringify(out.slice(0,200));}
""",
"contacts": r"""
function run(a){const [query,limit]=a;const P=Application('Contacts');const q=(query||'').toLowerCase();
const names=P.people.name(),orgs=P.people.organization();const idx=[];
for(let i=0;i<names.length&&idx.length<(+limit||10);i++)if(String(names[i]).toLowerCase().includes(q)||String(orgs[i]||'').toLowerCase().includes(q))idx.push(i);
return JSON.stringify(idx.map(i=>{const p=P.people[i];return {name:names[i],org:orgs[i],phones:p.phones.value(),emails:p.emails.value()};}));}
""",
"imessage_send": r"""
function run(a){const [to,text]=a;const M=Application('Messages');
const svc=M.accounts.whose({serviceType:'iMessage'})()[0]||M.accounts()[0];
const b=svc.participants.whose({handle:to})()[0]||svc.participants.byName(to);M.send(text,{to:b});return JSON.stringify({sent:true,to});}
""",
}


APP_OF = {"notes": "Notes", "mail": "Mail", "calendar": "Calendar", "reminders": "Reminders",
          "contacts": "Contacts", "imessage_send": "Messages"}


def _launch(app: str) -> None:
    """AppleScript from FoBridge can't auto-launch some apps (-600), so open them hidden first."""
    subprocess.run(["open", "-g", "-a", app], capture_output=True, timeout=20)
    for _ in range(20):
        if subprocess.run(["pgrep", "-x", app], capture_output=True).returncode == 0:
            break
        __import__("time").sleep(0.5)
    __import__("time").sleep(1.5)


def _jxa(name: str, args: list[Any], timeout: float = 90) -> Any:
    argv = ["osascript", "-l", "JavaScript", "-e", JXA[name], *["" if x is None else str(x) for x in args]]
    r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0 and "-600" in r.stderr and name in APP_OF:
        _launch(APP_OF[name])
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    side_effect = name == "imessage_send" or (args and str(args[0]) in
                                              ("send", "draft", "create", "add", "append", "complete"))
    if r.returncode != 0 and "-1712" in r.stderr and not side_effect:  # app was still loading; read-only retry
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        err = r.stderr.strip()
        if "-1743" in err or "Not authorized" in err:
            err += "  -> macOS Automation permission missing: allow FoBridge to control this app " \
                   "(System Settings > Privacy & Security > Automation)."
        raise RuntimeError(err[-1500:])
    out = r.stdout.strip()
    try:
        return json.loads(out)
    except ValueError:
        return out


EK = state.PROJECT / "build/FoBridge.app/Contents/MacOS/fobridge-ek"


def _ek(args: list[str], timeout: float = 70) -> Any:
    """EventKit helper (fast, handles recurring events, independent of the Reminders/Calendar apps)."""
    r = subprocess.run([str(EK), *[str(a) for a in args]], capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[-1500:] or f"fobridge-ek exit {r.returncode}")
    return json.loads(r.stdout or "null")


async def ek(*args: Any, timeout: float = 70) -> Any:
    return await asyncio.to_thread(_ek, [str(a) for a in args], timeout)


async def jxa(name: str, *args: Any, timeout: float = 90) -> Any:
    return await asyncio.to_thread(_jxa, name, list(args), timeout)


def _recent_imessages(limit: int, handle: str) -> list[dict[str, Any]]:
    db = Path.home() / "Library/Messages/chat.db"
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
    q = ("select datetime(m.date/1000000000+978307200,'unixepoch','localtime'), h.id, m.is_from_me, "
         "m.text, m.attributedBody from message m left join handle h on m.handle_id=h.ROWID "
         "where (m.text is not null or m.attributedBody is not null) ")
    params: list[Any] = []
    if handle:
        q += "and h.id like ? "
        params.append(f"%{handle}%")
    q += "order by m.date desc limit ?"
    params.append(limit)
    rows = con.execute(q, params).fetchall()
    con.close()
    return [{"time": t, "handle": h, "from_me": bool(me), "text": tx or _ab_text(ab)} for t, h, me, tx, ab in rows]


def _ab_text(blob: bytes | None) -> str:
    """Pull the plain string out of an NSAttributedString typedstream (macOS 13+ stores text only here)."""
    if not blob:
        return ""
    i = blob.find(b"NSString")
    if i < 0:
        return ""
    j = blob.find(b"+", i)
    if j < 0:
        return ""
    n, k = blob[j + 1], j + 2
    if n == 0x81:
        n, k = int.from_bytes(blob[k:k + 2], "little"), k + 2
    elif n == 0x82:
        n, k = int.from_bytes(blob[k:k + 4], "little"), k + 4
    return blob[k:k + n].decode("utf-8", "replace")


PROBES: dict[str, list[str]] = {
    "automation:System Events": ["osascript", "-e", 'tell application "System Events" to get name of first process'],
    "automation:Notes": ["osascript", "-e", 'tell application "Notes" to count notes'],
    "automation:Mail": ["osascript", "-e", 'with timeout of 90 seconds\ntell application "Mail" to count accounts\nend timeout'],
    "calendars": [str(state.PROJECT / "build/FoBridge.app/Contents/MacOS/fobridge-ek"), "calendars"],
    "reminders": [str(state.PROJECT / "build/FoBridge.app/Contents/MacOS/fobridge-ek"), "reminder-lists"],
    "automation:Contacts": ["osascript", "-e", 'tell application "Contacts" to count people'],
    "automation:Messages": ["osascript", "-e", 'tell application "Messages" to count accounts'],
    "automation:Finder": ["osascript", "-e", 'tell application "Finder" to get name of startup disk'],
    "automation:Music": ["osascript", "-e", 'tell application "Music" to get player state'],
    "full_disk_access": ["sqlite3", str(Path.home() / "Library/Messages/chat.db"), "select count(*) from handle"],
    "microphone": ["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "avfoundation", "-i", ":0", "-t", "0.5",
                   "-f", "null", "-"],
}


def _probe(argv: list[str], timeout: float) -> dict[str, Any]:
    if "Mail" in " ".join(argv):
        timeout = max(timeout, 90)  # Mail can take a minute to launch
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        m = re.search(r'application "([^"]+)"', " ".join(argv))
        if r.returncode != 0 and "-600" in r.stderr and m:
            _launch(m.group(1))
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        ok = r.returncode == 0
        return {"ok": ok, "detail": (r.stdout if ok else r.stderr).strip()[-200:]}
    except subprocess.TimeoutExpired:
        return {"ok": None, "detail": "no answer (a permission prompt is probably waiting on screen)"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": str(e)}


APP_BUNDLE = state.PROJECT / "build" / "FoBridge.app"
PANES = {
    "full_disk_access": "Privacy_AllFiles", "microphone": "Privacy_Microphone",
    "calendars": "Privacy_Calendars", "reminders": "Privacy_Reminders",
    "screen_recording(own)": "Privacy_ScreenCapture", "automation": "Privacy_Automation",
    "cua-driver (accessibility+screen)": "Privacy_Accessibility",
}
LABELS = {"calendars": "Calendars (EventKit)", "reminders": "Reminders (EventKit)","full_disk_access": "Full Disk Access (Messages history, Mail files)",
          "microphone": "Microphone", "screen_recording(own)": "Screen Recording (own; cua fallback exists)",
          "cua-driver (accessibility+screen)": "cua-driver: Accessibility + Screen Recording"}
CACHE: dict[str, Any] = {"checked_at": None, "items": {}, "missing": []}


def _meta(key: str, v: dict[str, Any]) -> dict[str, Any]:
    v = dict(v)
    v["label"] = LABELS.get(key) or key.replace("automation:", "Automation: ")
    if key.startswith("automation:") or key in ("microphone", "calendars", "reminders"):
        v["fixable"] = "prompt"  # macOS shows a prompt when we try; if denied before -> settings
    elif key in PANES:
        v["fixable"] = "settings"
    else:
        v["fixable"] = None
    return v


def check_and_cache(timeout: float = 25, full: bool = True) -> dict[str, Any]:
    items = {k: _meta(k, v) for k, v in permissions_check(timeout, full).items()}
    missing = [k for k, v in items.items() if v["ok"] is not True]
    prev = set(CACHE["missing"])
    CACHE.update(checked_at=state.now(), items=items, missing=missing)
    if set(missing) != prev:
        state.events.add(kind="system", name="permissions",
                         summary=("missing: " + ", ".join(missing)) if missing else "all allowed",
                         ok=not missing)
    return CACHE


def _open_pane(anchor: str) -> None:
    subprocess.run(["open", f"x-apple.systempreferences:com.apple.preference.security?{anchor}"],
                   capture_output=True, timeout=15)


def fix(item: str) -> dict[str, Any]:
    """Self-heal one permission: re-trigger the macOS prompt, or open the right Settings pane."""
    if item == "all":
        return {"results": {k: fix(k) for k in list(CACHE["missing"])}}
    if item.startswith("automation:") or item in ("microphone", "calendars", "reminders"):
        r = _probe(PROBES[item], 60)  # macOS shows the prompt if the decision isn't made yet
        if r["ok"]:
            check_and_cache()
            return {"ok": True, "action": "prompt accepted"}
        # Already decided "Don't Allow": macOS won't ask again. A tccutil reset would wipe EVERY
        # automation grant of the app (and relaunch it), so just open the right Settings pane.
        _open_pane(PANES["automation" if item.startswith("automation:") else item])
        check_and_cache()
        return {"ok": bool(r["ok"]), "action": "re-prompted" if r["ok"] else "denied earlier: opened Settings > Automation, enable it under FoBridge"}
    if item in PANES:
        _open_pane(PANES[item])
        if item != "cua-driver (accessibility+screen)":
            subprocess.run(["open", "-R", str(APP_BUNDLE)], capture_output=True, timeout=15)
            hint = "Settings opened + FoBridge.app revealed in Finder: turn it on (or drag it into the list)."
        else:
            subprocess.run(["cua-driver", "permissions", "grant"], capture_output=True, timeout=60)
            hint = "ran `cua-driver permissions grant`"
        state.events.add(kind="system", name="permissions_fix", summary=f"{item}: {hint}")
        return {"ok": True, "action": hint}
    return {"ok": False, "action": f"unknown item {item}"}


CHEAP = ("automation:System Events", "full_disk_access")


def permissions_check(timeout: float = 25, full: bool = True) -> dict[str, Any]:
    keys = PROBES if full else [k for k in PROBES if k in CHEAP]
    res = {k: _probe(PROBES[k], timeout) for k in keys}
    if not full:  # keep last full results for app probes
        res = {**{k: v for k, v in CACHE.get("items", {}).items() if k in PROBES}, **res}
    shot = state.STATE / "media" / "permcheck.png"
    shot.parent.mkdir(parents=True, exist_ok=True)
    shot.unlink(missing_ok=True)
    subprocess.run(["screencapture", "-x", str(shot)], capture_output=True, timeout=20)
    res["screen_recording(own)"] = {"ok": shot.exists() and shot.stat().st_size > 0,
                                    "detail": "fallback via cua-driver works regardless"}
    cd = subprocess.run(["cua-driver", "permissions", "status"], capture_output=True, text=True, timeout=20)
    res["cua-driver (accessibility+screen)"] = {"ok": cd.stdout.count("granted") >= 2, "detail": cd.stdout.strip()[:200]}
    shot.unlink(missing_ok=True)
    return res


def register(server: Any) -> None:
    from .fo_client import beeper

    @server.tool(description="Apple Notes on this Mac. action: search (query optional, empty = recent) | "
                 "read (title) | create (title, body HTML/text, folder optional) | append (title, body) | folders.")
    async def notes(action: str = "search", query: str = "", title: str = "", body: str = "",
                    folder: str = "", limit: int = 20) -> Any:
        return await jxa("notes", action, query, title, body, folder, limit)

    @server.tool(description="Apple Mail on this Mac (all accounts configured in Mail). action: recent | unread | "
                 "search (query in subject/sender) | read (same filters, includes bodies) | accounts | "
                 "draft (opens a draft window: to comma-separated, subject, body) | send (sends immediately).")
    async def mail(action: str = "recent", query: str = "", limit: int = 15, to: str = "",
                   subject: str = "", body: str = "") -> Any:
        return await jxa("mail", action, "INBOX", query, limit, to, subject, body, "", timeout=85)

    @server.tool(description="Apple Calendar on this Mac. action: events (next N days, default 1) | calendars | "
                 "create (title, start ISO, end ISO optional, calendar optional, notes).")
    async def calendar(action: str = "events", days: int = 1, title: str = "", start: str = "",
                       end: str = "", calendar_name: str = "", notes: str = "") -> Any:
        if action == "events":
            return await ek("events", max(1, min(int(days), 60)))
        if action == "calendars":
            return await ek("calendars")
        if action == "create":
            return await ek("add-event", title, start, end, calendar_name, notes)
        raise ValueError("action: events | calendars | create")

    @server.tool(description="Apple Reminders on this Mac. action: open (open reminders, list optional) | lists | "
                 "add (title, list optional, due ISO optional, notes) | complete (title).")
    async def reminders(action: str = "open", list_name: str = "", title: str = "", due: str = "",
                        notes: str = "") -> Any:
        if action == "open":
            return await ek("reminders", list_name)
        if action == "lists":
            return await ek("reminder-lists")
        if action == "add":
            return await ek("add-reminder", title, list_name, due, notes)
        if action == "complete":
            return await ek("complete", title)
        raise ValueError("action: open | lists | add | complete")

    @server.tool(description="Search Apple Contacts on this Mac by name or company; returns phones and emails.")
    async def contacts(query: str, limit: int = 10) -> Any:
        return await jxa("contacts", query, limit)

    @server.tool(description="iMessage/SMS via Messages.app on this Mac. action: recent (latest messages, "
                 "optional handle filter = phone/email substring; needs Full Disk Access) | send (to = phone "
                 "in +90… format or Apple ID email, text).")
    async def imessage(action: str = "recent", to: str = "", text: str = "", limit: int = 30) -> Any:
        if action == "send":
            if not to or not text:
                raise ValueError("send needs to and text")
            return await jxa("imessage_send", to, text)
        try:
            return await asyncio.to_thread(_recent_imessages, int(limit), to)
        except sqlite3.OperationalError as e:
            raise RuntimeError(f"{e}: FoBridge needs Full Disk Access to read Messages history") from e

    @server.tool(description="Beeper (unified inbox on this Mac: WhatsApp, Telegram, Signal, Instagram, "
                 "iMessage, etc.) through Beeper Desktop's MCP. tool='list' shows available Beeper tools "
                 "and their arguments; otherwise calls that Beeper tool with `arguments` (e.g. search chats, "
                 "list/read messages, send a message).")
    async def beeper_call(tool: str = "list", arguments: dict[str, Any] | None = None) -> Any:
        if not beeper.authorized:
            raise RuntimeError("Beeper not linked yet: the user must run `fo-bridge login beeper` and approve in Beeper")
        if tool == "list":
            ts = beeper.tools or await beeper.refresh_tools()
            return [{"name": t["name"], "description": t["description"],
                     "args": list(((t.get("schema") or {}).get("properties") or {}).keys())} for t in ts]
        r = await beeper.call(tool, arguments or {})
        if not r["ok"]:
            raise RuntimeError(r["text"][:3000])
        return r["structured"] or r["text"]

    @server.tool(description="Check which macOS permissions the bridge has (Automation per app, Full Disk "
                 "Access, Microphone, Screen Recording, cua-driver). fix='<item>' or 'all' self-heals: "
                 "re-triggers the macOS prompt or opens the right System Settings pane for the user.")
    async def mac_permissions_check(fix_item: str = "") -> Any:
        if fix_item:
            return await asyncio.to_thread(fix, fix_item)
        return await asyncio.to_thread(check_and_cache)
