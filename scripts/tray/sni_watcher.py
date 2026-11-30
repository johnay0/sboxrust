"""A stand-in StatusNotifierWatcher (what a desktop's tray hosts) for testing. Prints each registered item."""
import sys
from gi.repository import Gio, GLib
XML = """<node><interface name="org.kde.StatusNotifierWatcher">
<method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
<method name="RegisterStatusNotifierHost"><arg type="s" direction="in"/></method>
<property name="RegisteredStatusNotifierItems" type="as" access="read"/>
<property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
<property name="ProtocolVersion" type="i" access="read"/>
<signal name="StatusNotifierItemRegistered"><arg type="s"/></signal>
</interface></node>"""
items = []
def call(conn, sender, path, iface, method, params, inv):
    if method == "RegisterStatusNotifierItem":
        svc = params.unpack()[0]
        name = sender if svc.startswith("/") else svc
        items.append(name)
        print("REGISTERED", name, svc, flush=True)
    inv.return_value(None)
def prop(conn, sender, path, iface, name):
    return {"RegisteredStatusNotifierItems": GLib.Variant("as", items),
            "IsStatusNotifierHostRegistered": GLib.Variant("b", True),
            "ProtocolVersion": GLib.Variant("i", 0)}[name]
def acquired(conn, name):
    print("WATCHER READY", flush=True)
info = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]
def bus(conn, name):
    conn.register_object("/StatusNotifierWatcher", info, call, prop, None)
Gio.bus_own_name(Gio.BusType.SESSION, "org.kde.StatusNotifierWatcher", 0, bus, acquired, None)
GLib.MainLoop().run()
