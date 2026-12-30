import socket
import threading
import webbrowser
from kivy.app import App
from kivy.clock import Clock
from kivy.core.clipboard import Clipboard
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.scrollview import ScrollView
from kivy.uix.gridlayout import GridLayout

class WiFiGuardAndroid(App):
    def build(self):
        self.title = "WiFi Guard Mobile"
        root = BoxLayout(orientation='vertical', padding=12, spacing=10)

        # Header
        header = Label(
            text="WiFi Guard - Connected Devices Scanner",
            size_hint_y=None,
            height=45,
            bold=True,
            font_size='18sp',
            color=(0.22, 0.74, 0.97, 1)
        )
        root.add_widget(header)

        self.status_lbl = Label(
            text="Tap 'Scan WiFi' to detect connected devices",
            size_hint_y=None,
            height=35,
            font_size='14sp'
        )
        root.add_widget(self.status_lbl)

        # Buttons Row
        btn_row = BoxLayout(size_hint_y=None, height=50, spacing=10)
        self.scan_btn = Button(
            text="Scan WiFi",
            background_color=(0.01, 0.52, 0.78, 1),
            bold=True
        )
        self.scan_btn.bind(on_press=self.start_scan)
        btn_row.add_widget(self.scan_btn)

        self.router_btn = Button(
            text="Open Router Block Page",
            background_color=(0.86, 0.15, 0.15, 1),
            bold=True
        )
        self.router_btn.bind(on_press=self.open_router)
        btn_row.add_widget(self.router_btn)
        root.add_widget(btn_row)

        # Scrollable Devices List
        scroll = ScrollView()
        self.device_list = GridLayout(cols=1, spacing=8, size_hint_y=None)
        self.device_list.bind(minimum_height=self.device_list.setter('height'))
        scroll.add_widget(self.device_list)
        root.add_widget(scroll)

        self.gateway_ip = self.detect_local_prefix() + "1"
        return root

    def detect_local_prefix(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return ".".join(local_ip.split(".")[:3]) + "."
        except Exception:
            return "192.168.1."

    def start_scan(self, instance):
        self.scan_btn.disabled = True
        self.device_list.clear_widgets()
        prefix = self.detect_local_prefix()
        self.gateway_ip = prefix + "1"
        self.status_lbl.text = f"Scanning {prefix}1 - 254 ..."
        threading.Thread(target=self.scan_subnet, args=(prefix,), daemon=True).start()

    def check_host(self, ip, found_list):
        # Ping/TCP check aur ARP table se MAC nikalna
        for port in (80, 443, 53, 62078, 5555):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.25)
            try:
                res = s.connect_ex((ip, port))
                if res in (0, 111, 10061):
                    found_list.append(ip)
                    break
            except Exception:
                pass
            finally:
                s.close()

    def read_arp_table(self):
        arp_map = {}
        try:
            with open("/proc/net/arp", "r") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                        arp_map[parts[0]] = parts[3].upper()
        except Exception:
            pass
        return arp_map

    def scan_subnet(self, prefix):
        found_ips = []
        threads = []
        for i in range(1, 255):
            ip = f"{prefix}{i}"
            t = threading.Thread(target=self.check_host, args=(ip, found_ips))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        arp_table = self.read_arp_table()
        all_ips = sorted(set(found_ips) | set(arp_table.keys()), key=lambda x: int(x.split(".")[-1]))

        def update_ui(dt):
            if not all_ips:
                self.status_lbl.text = "No extra devices found (Ensure WiFi is ON)"
            else:
                self.status_lbl.text = f"Found {len(all_ips)} Device(s) on WiFi"
                for ip in all_ips:
                    mac = arp_table.get(ip, "MAC Protected (Android 10+)")
                    role = " [ROUTER]" if ip == self.gateway_ip else ""
                    row = BoxLayout(size_hint_y=None, height=65, spacing=6)
                    lbl = Label(
                        text=f"IP: {ip}{role}\nMAC: {mac}",
                        halign="left",
                        valign="middle",
                        font_size="13sp"
                    )
                    lbl.bind(size=lbl.setter('text_size'))
                    row.add_widget(lbl)

                    if ip != self.gateway_ip:
                        btn_copy = Button(
                            text="Copy & Block",
                            size_hint_x=None,
                            width=130,
                            background_color=(0.86, 0.15, 0.15, 1)
                        )
                        btn_copy.bind(on_press=lambda inst, m=mac, i=ip: self.copy_and_block(m, i))
                        row.add_widget(btn_copy)

                    self.device_list.add_widget(row)
            self.scan_btn.disabled = False

        Clock.schedule_once(update_ui)

    def copy_and_block(self, mac, ip):
        Clipboard.copy(mac if ":" in mac else ip)
        self.status_lbl.text = f"Copied {mac}! Paste in Router MAC Filter."
        webbrowser.open(f"http://{self.gateway_ip}")

    def open_router(self, instance):
        webbrowser.open(f"http://{self.gateway_ip}")

if __name__ == "__main__":
    WiFiGuardAndroid().run()
