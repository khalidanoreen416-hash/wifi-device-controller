import socket
import threading
import webbrowser
import flet as ft

def main(page: ft.Page):
    page.title = "WiFi Guard Mobile"
    page.theme_mode = ft.ThemeMode.DARK
    page.padding = 16
    page.scroll = ft.ScrollMode.AUTO

    def get_local_prefix():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return ".".join(local_ip.split(".")[:3]) + "."
        except Exception:
            return "192.168.1."

    gateway_ip = [get_local_prefix() + "1"]

    status_text = ft.Text(
        "Tap 'Scan WiFi' to detect connected devices",
        color=ft.Colors.CYAN_300,
        size=14
    )
    devices_col = ft.Column(spacing=10)

    def copy_and_block(ip, mac):
        val = mac if ":" in mac else ip
        page.set_clipboard(val)
        status_text.value = f"Copied {val}! Paste in Router MAC Filter."
        status_text.color = ft.Colors.AMBER_300
        page.update()
        webbrowser.open(f"http://{gateway_ip[0]}")

    def read_arp_table():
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

    def check_host(ip, found_list):
        for port in (80, 443, 53, 62078, 5555):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.25)
            try:
                if s.connect_ex((ip, port)) in (0, 111, 10061):
                    found_list.append(ip)
                    break
            except Exception:
                pass
            finally:
                s.close()

    def scan_worker(prefix):
        found_ips = []
        threads = [threading.Thread(target=check_host, args=(f"{prefix}{i}", found_ips)) for i in range(1, 255)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        arp_table = read_arp_table()
        all_ips = sorted(set(found_ips) | set(arp_table.keys()), key=lambda x: int(x.split(".")[-1]))

        devices_col.controls.clear()
        if not all_ips:
            status_text.value = "No extra devices found (Ensure WiFi is ON)"
            status_text.color = ft.Colors.RED_300
        else:
            status_text.value = f"Found {len(all_ips)} Device(s) on WiFi"
            status_text.color = ft.Colors.GREEN_300
            for ip in all_ips:
                mac = arp_table.get(ip, "MAC Protected (Android 10+)")
                is_router = ip == gateway_ip[0]
                role = " [ROUTER]" if is_router else ""
                
                action_btn = (
                    ft.ElevatedButton(
                        "Copy & Block",
                        bgcolor=ft.Colors.RED_700,
                        color=ft.Colors.WHITE,
                        on_click=lambda e, i=ip, m=mac: copy_and_block(i, m)
                    )
                    if not is_router
                    else ft.Text("Gateway", color=ft.Colors.BLUE_300, weight=ft.FontWeight.BOLD)
                )

                card = ft.Container(
                    bgcolor=ft.Colors.BLUE_GREY_900,
                    padding=12,
                    border_radius=10,
                    content=ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        controls=[
                            ft.Column(
                                spacing=2,
                                controls=[
                                    ft.Text(f"IP: {ip}{role}", weight=ft.FontWeight.BOLD, size=15),
                                    ft.Text(f"MAC: {mac}", size=12, color=ft.Colors.GREY_400),
                                ]
                            ),
                            action_btn
                        ]
                    )
                )
                devices_col.controls.append(card)

        scan_btn.disabled = False
        page.update()

    def start_scan(e):
        scan_btn.disabled = True
        devices_col.controls.clear()
        prefix = get_local_prefix()
        gateway_ip[0] = prefix + "1"
        status_text.value = f"Scanning {prefix}1 - 254 ..."
        status_text.color = ft.Colors.ORANGE_300
        page.update()
        threading.Thread(target=scan_worker, args=(prefix,), daemon=True).start()

    scan_btn = ft.ElevatedButton(
        "Scan WiFi",
        icon=ft.Icons.WIFI_FIND,
        bgcolor=ft.Colors.BLUE_700,
        color=ft.Colors.WHITE,
        on_click=start_scan
    )

    router_btn = ft.ElevatedButton(
        "Open Router",
        icon=ft.Icons.SECURITY,
        bgcolor=ft.Colors.RED_700,
        color=ft.Colors.WHITE,
        on_click=lambda e: webbrowser.open(f"http://{gateway_ip[0]}")
    )

    page.add(
        ft.Text("WiFi Guard Mobile", size=22, weight=ft.FontWeight.BOLD, color=ft.Colors.CYAN_400),
        status_text,
        ft.Row([scan_btn, router_btn], spacing=10),
        ft.Divider(),
        devices_col
    )

ft.app(main)
