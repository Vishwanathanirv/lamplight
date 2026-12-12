import type { Device } from "./types";

export type Brand = "airtel" | "jio" | "tplink" | "asus" | "netgear" | "unifi" | "other";

export type BrandInfo = { id: Brand; name: string; open: string; login: string };

/** Where to open each router's settings and where its password usually is. Menu names change between firmware versions. */
export const BRANDS: BrandInfo[] = [
  { id: "airtel", name: "Airtel Xstream", open: "Open 192.168.1.1 in a browser.", login: "The login is on the sticker under the box, or in the Airtel Thanks app." },
  { id: "jio", name: "JioFiber", open: "Open 192.168.29.1 or 192.168.31.1 in a browser, or use the MyJio app.", login: "The login is on the sticker under the box." },
  { id: "tplink", name: "TP-Link", open: "Open tplinkwifi.net or 192.168.0.1 in a browser, or use the Tether app.", login: "The password is the one you set on first setup." },
  { id: "asus", name: "ASUS", open: "Open router.asus.com or 192.168.50.1 in a browser, or use the ASUS Router app.", login: "The password is the one you set on first setup." },
  { id: "netgear", name: "Netgear", open: "Open routerlogin.net in a browser, or use the Nighthawk app.", login: "The username is admin. The password is the one you set on first setup." },
  { id: "unifi", name: "UniFi", open: "Open the UniFi Network app or your controller's address.", login: "Sign in with your UniFi account." },
  { id: "other", name: "Another router", open: "Open the router's address in a browser. It's the gateway address shown in this app.", login: "The login is often on a sticker on the router." },
];

/** Works out the router brand from what the scan saw. Falls back to "other". */
export function brandOf(d: Pick<Device, "vendor" | "hostname" | "details">): Brand {
  const text = [d.vendor, d.hostname, d.details?.maker, d.details?.model, d.details?.name, ...(d.details?.web ?? []).map((w) => `${w.title ?? ""} ${w.server ?? ""}`)].join(" ");
  if (/airtel|xstream/i.test(text)) return "airtel";
  if (/jio/i.test(text)) return "jio";
  if (/tp-?link|archer|deco/i.test(text)) return "tplink";
  if (/asus/i.test(text)) return "asus";
  if (/netgear|nighthawk|orbi/i.test(text)) return "netgear";
  if (/ubiquiti|unifi|ubnt/i.test(text)) return "unifi";
  return "other";
}

export type Topic = "upnp" | "upnp-mapping" | "guest" | "admin-https" | "firmware" | "wps" | "remote-admin" | "dns";

export const TOPIC_NAME: Record<Topic, string> = {
  upnp: "Turn off UPnP",
  "upnp-mapping": "Close the doors it opened",
  guest: "Put gadgets on their own network",
  "admin-https": "Use the encrypted settings page",
  firmware: "Update the router",
  wps: "Turn off WPS",
  "remote-admin": "Turn off remote management",
  dns: "Check the DNS the router uses",
};

const WHERE: Record<Topic, Record<Brand, string>> = {
  upnp: {
    airtel: "Look under Advanced, then NAT or UPnP, and switch UPnP off.",
    jio: "Look under Settings, then Advanced or Network, for UPnP and switch it off. If the app has no such switch, ask Jio support to turn it off.",
    tplink: "Advanced, NAT Forwarding, UPnP: switch it off.",
    asus: "WAN, Internet Connection, set \"Enable UPnP\" to No.",
    netgear: "Advanced, Advanced Setup, UPnP: untick \"Turn UPnP On\".",
    unifi: "Settings, Security (or Routing and Firewall), Internet: switch UPnP off.",
    other: "Look for UPnP under Advanced, NAT or WAN settings and switch it off.",
  },
  "upnp-mapping": {
    airtel: "Look under Advanced, NAT, Port forwarding and UPnP, and delete the rows that point at the device.",
    jio: "Look under Settings, Advanced, Port forwarding and delete the rows that point at the device.",
    tplink: "Advanced, NAT Forwarding, UPnP lists the doors. Switch UPnP off to close them all.",
    asus: "WAN, Port Forwarding, and the UPnP list under Network Map. Switch UPnP off to close them all.",
    netgear: "Advanced, Advanced Setup, UPnP shows the doors. Switch UPnP off to close them all.",
    unifi: "Settings, Routing and Firewall, Port Forwarding. Switch UPnP off to close the automatic ones.",
    other: "Look for a UPnP or port forwarding list and delete the rows that point at the device.",
  },
  guest: {
    airtel: "Open Wi-Fi settings and turn on the guest network, then reconnect the gadgets to it. If the box has no guest option, add your own router behind it.",
    jio: "Open Wi-Fi settings and turn on the guest network, then reconnect the gadgets to it. If the box has no guest option, add your own router behind it.",
    tplink: "Wireless, Guest Network: turn it on, and leave \"Allow guests to see each other and access my local network\" unticked.",
    asus: "Guest Network: enable one, and set \"Access Intranet\" to Disable.",
    netgear: "Guest Wi-Fi: enable it, and leave \"Allow guests to see each other and access my local network\" unticked.",
    unifi: "Settings, WiFi: create a network for gadgets, tick \"Isolate network\" or use a separate VLAN with a firewall rule that blocks it from your main network.",
    other: "Turn on the guest network in the Wi-Fi settings and make sure it can't see your main network.",
  },
  "admin-https": {
    airtel: "Use the app, or look for HTTPS or remote management under Advanced, Administration.",
    jio: "Use the MyJio app for changes. The web page on the box may not offer HTTPS.",
    tplink: "System Tools, Administration (or Advanced, System, Administration): turn on \"Local management via HTTPS\".",
    asus: "Administration, System: set \"Enable Web Access from WAN\" to No and \"Authentication Method\" to HTTPS.",
    netgear: "Use https://routerlogin.net, or turn HTTPS on under Advanced, Administration.",
    unifi: "The UniFi Network app uses HTTPS already.",
    other: "Open the settings page with https:// and turn HTTPS on under Administration.",
  },
  firmware: {
    airtel: "Airtel updates the box for you. If it looks stuck, restart it and ask support for the current version.",
    jio: "Jio updates the box for you. If it looks stuck, restart it and ask support for the current version.",
    tplink: "Advanced, System, Firmware Update (or the Tether app): check for an update.",
    asus: "Administration, Firmware Upgrade: check now.",
    netgear: "Advanced, Administration, Firmware Update: check.",
    unifi: "Settings, Control Plane, Updates (or the app's Devices tab): update.",
    other: "Look for Firmware or Software Update under Administration or System Tools and check for a new version.",
  },
  wps: {
    airtel: "Under Wi-Fi settings, switch WPS off.",
    jio: "Under Wi-Fi settings, switch WPS off if the option shows.",
    tplink: "Advanced, Wireless, WPS (or Wireless, WPS): switch it off.",
    asus: "Wireless, WPS: switch it off.",
    netgear: "Advanced Setup, Wireless Settings: untick WPS.",
    unifi: "UniFi has no WPS, so there is nothing to turn off.",
    other: "Under Wi-Fi or Wireless settings, switch WPS off.",
  },
  "remote-admin": {
    airtel: "Under Advanced, Administration or Remote Access, switch off remote management on the internet side.",
    jio: "Under Settings, Remote Access, switch it off.",
    tplink: "System Tools, Administration: untick \"Remote Management\".",
    asus: "Administration, System: set \"Enable Web Access from WAN\" to No.",
    netgear: "Advanced, Administration, Remote Management: untick \"Turn Remote Management On\".",
    unifi: "The settings page isn't reachable from the internet unless you opened it yourself.",
    other: "Look for Remote Management or Remote Access under Administration and switch it off.",
  },
  dns: {
    airtel: "Under Advanced, WAN, DNS: use an address you trust, like 1.1.1.1 or 9.9.9.9.",
    jio: "Under Settings, Network, DNS: use an address you trust, like 1.1.1.1 or 9.9.9.9, if the option shows.",
    tplink: "Advanced, Network, Internet: set a DNS server you trust, like 1.1.1.1 or 9.9.9.9.",
    asus: "WAN, Internet Connection: set the DNS server you trust, like 1.1.1.1 or 9.9.9.9.",
    netgear: "Advanced, Setup, Internet Setup: use these DNS servers, like 1.1.1.1 or 9.9.9.9.",
    unifi: "Settings, Internet: set the DNS servers to ones you trust, like 1.1.1.1 or 9.9.9.9.",
    other: "Under WAN or Internet settings, set a DNS server you trust, like 1.1.1.1 or 9.9.9.9.",
  },
};

/** A router's checklist for one job: how to open it, then the exact menu, then a note that names differ. */
export function routerSteps(brand: Brand, topic: Topic): string[] {
  const b = BRANDS.find((x) => x.id === brand) ?? BRANDS[BRANDS.length - 1];
  return [b.open, b.login, WHERE[topic][brand], "Menu names change between firmware versions. If you can't find it, search the router's manual for the word in quotes."];
}

/** The topic an issue belongs to, when the router can fix it. */
export function topicOf(issueId: string): Topic | undefined {
  return (
    {
      upnp: "upnp" as const,
      "upnp-mapping": "upnp-mapping" as const,
      "guest-network": "guest" as const,
      "router-http": "admin-https" as const,
      "login-http": "admin-https" as const,
      "dns-hijack": "dns" as const,
    } as Record<string, Topic | undefined>
  )[issueId];
}

/** Jobs the scan can't see from inside the network, worth checking on any router. */
export const UNSEEN: Topic[] = ["wps", "remote-admin", "firmware"];

export type Firewall = { ufw: string; nft: string; pf: string; win: string };

/**
 * Commands that block one port from the rest of the network on this computer. They block inbound
 * traffic on every interface except the loopback one, so the app still works for you on this machine.
 * Running one twice does not add the rule twice. They have not been run on any real computer.
 */
export function firewall(port: number, proto: "tcp" | "udp" = "tcp"): Firewall | null {
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return {
    ufw: `sudo ufw deny in proto ${proto} to any port ${port}\nsudo ufw enable`,
    nft: `sudo nft add table inet lamplight\nsudo nft 'add chain inet lamplight input { type filter hook input priority 0; policy accept; }'\nsudo nft list chain inet lamplight input | grep -q '${proto} dport ${port} ' || sudo nft add rule inet lamplight input iifname != "lo" ${proto} dport ${port} drop`,
    win: `netsh advfirewall firewall delete rule name="Lamplight block ${port}"\nnetsh advfirewall firewall add rule name="Lamplight block ${port}" dir=in action=block protocol=${proto.toUpperCase()} localport=${port}`,
    pf: `grep -q 'proto ${proto} from any to any port ${port}
  };
}
 /etc/pf.conf || echo 'block drop in quick on ! lo0 proto ${proto} from any to any port ${port}' | sudo tee -a /etc/pf.conf\nsudo pfctl -f /etc/pf.conf\nsudo pfctl -e`,
  };
}
