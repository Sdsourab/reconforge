import { describe, expect, it } from "vitest";
import { isBlockedIPv4, isBlockedIPv6, isBlockedIp } from "@/lib/security/ssrf";

describe("SSRF IP Guard", () => {
  it("blocks loopback, private RFC1918, link-local, CGNAT, and cloud metadata IPv4", () => {
    const blocked = [
      "0.0.0.0",
      "10.0.0.1",
      "10.255.255.254",
      "100.64.0.1",
      "127.0.0.1",
      "127.0.0.53",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.255",
      "192.0.2.1",
      "192.168.1.10",
      "198.18.0.1",
      "198.51.100.5",
      "203.0.113.9",
      "224.0.0.1",
      "255.255.255.255",
    ];
    for (const ip of blocked) {
      expect(isBlockedIPv4(ip), `expected ${ip} to be blocked`).toBe(true);
      expect(isBlockedIp(ip), `expected ${ip} to be blocked`).toBe(true);
    }
  });

  it("allows standard public IPv4 addresses", () => {
    expect(isBlockedIPv4("93.184.216.34")).toBe(false);
    expect(isBlockedIPv4("1.1.1.1")).toBe(false);
    expect(isBlockedIPv4("8.8.8.8")).toBe(false);
    expect(isBlockedIPv4("172.32.0.1")).toBe(false);
  });

  it("blocks loopback, ULA, metadata, link-local, and IPv4-mapped private IPv6", () => {
    const blocked = [
      "::",
      "::1",
      "fc00::1",
      "fd00:ec2::254",
      "fe80::1",
      "ff02::1",
      "2001:db8::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:10.0.0.5",
      "64:ff9b::127.0.0.1",
    ];
    for (const ip of blocked) {
      expect(isBlockedIPv6(ip), `expected ${ip} to be blocked`).toBe(true);
    }
  });

  it("allows public IPv6 and public IPv4-mapped IPv6", () => {
    expect(isBlockedIPv6("2606:2800:220:1:248:1893:25c8:1946")).toBe(false);
    expect(isBlockedIPv6("2606:4700:4700::1111")).toBe(false);
    expect(isBlockedIPv6("::ffff:93.184.216.34")).toBe(false);
  });
});
