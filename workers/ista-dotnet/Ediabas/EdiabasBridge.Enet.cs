using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace BmwIstaBridge
{
    public sealed partial class EdiabasBridge
    {
        private static readonly Regex HsfzVinRegex = new Regex(@"VIN([A-HJ-NPR-Z0-9]{17})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex HsfzMacRegex = new Regex(@"MAC([0-9A-Fa-f]{12})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex HsfzDiagAddrRegex = new Regex(@"DIAGADR([0-9A-Fa-f]{2})", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex ValidDoipVinRegex = new Regex(@"^[A-HJ-NPR-Z0-9]{17}$", RegexOptions.Compiled);

        /// <summary>
        /// ENET HSFZ (UDP 6811) + DoIP (UDP 13400) vehicle auto-discovery.
        /// Sends broadcast probes to 255.255.255.255, 169.254.255.255, and active IPv4 subnet broadcasts,
        /// collects replies for timeoutMs (300..5000ms), and returns deduplicated vehicles by IP.
        /// </summary>
        public Dictionary<string, object> DiscoverEnetVehicles(int timeoutMs = 1500)
        {
            int effectiveTimeout = Math.Max(300, Math.Min(timeoutMs, 5000));
            var hsfzPayload = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x11 };
            // ISO 13400-2 DoIP Vehicle Identification Requests: v2 (0x02 0xFD), v3 (0x03 0xFC), universal (0xFF 0x00)
            var doipPayloads = new[]
            {
                new byte[] { 0x02, 0xFD, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 },
                new byte[] { 0x03, 0xFC, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 },
                new byte[] { 0xFF, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 }
            };

            var broadcastAddrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "255.255.255.255",
                "169.254.255.255"
            };

            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    var ipProps = ni.GetIPProperties();
                    foreach (var ua in ipProps.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (ua.IPv4Mask == null) continue;
                        var ipBytes = ua.Address.GetAddressBytes();
                        var maskBytes = ua.IPv4Mask.GetAddressBytes();
                        if (ipBytes.Length == 4 && maskBytes.Length == 4)
                        {
                            // Skip /32 masks (255.255.255.255 on VPN/PPP adapters) whose computed broadcast is their own unicast IP
                            if (maskBytes[0] == 255 && maskBytes[1] == 255 && maskBytes[2] == 255 && maskBytes[3] == 255)
                                continue;
                            var bcast = new byte[4];
                            for (int i = 0; i < 4; i++)
                                bcast[i] = (byte)(ipBytes[i] | (~maskBytes[i] & 0xFF));
                            broadcastAddrs.Add(new IPAddress(bcast).ToString());
                        }
                    }
                }
            }
            catch { }

            var vehiclesByIp = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);

            // Bind per-NIC sockets on all active IPv4 interfaces + IPAddress.Any (deduplicated)
            var bindAddrs = new HashSet<IPAddress> { IPAddress.Any };
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                            bindAddrs.Add(ua.Address);
                    }
                }
            }
            catch { }

            var hsfzSocks = new List<UdpClient>();
            var doipSocks = new List<UdpClient>();
            try
            {
                foreach (var bAddr in bindAddrs)
                {
                    var hs = CreateBroadcastUdpClient(bAddr);
                    if (hs != null) hsfzSocks.Add(hs);
                    var ds = CreateBroadcastUdpClient(bAddr);
                    if (ds != null) doipSocks.Add(ds);
                }

                foreach (var addrStr in broadcastAddrs)
                {
                    if (!IPAddress.TryParse(addrStr, out IPAddress ipAddr)) continue;
                    foreach (var hs in hsfzSocks)
                    {
                        try { hs.Send(hsfzPayload, hsfzPayload.Length, new IPEndPoint(ipAddr, 6811)); }
                        catch { }
                    }
                    foreach (var ds in doipSocks)
                    {
                        foreach (var dp in doipPayloads)
                        {
                            try { ds.Send(dp, dp.Length, new IPEndPoint(ipAddr, 13400)); }
                            catch { }
                        }
                    }
                }

                var sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < effectiveTimeout)
                {
                    bool gotAny = false;
                    foreach (var hs in hsfzSocks)
                    {
                        try
                        {
                            if (hs.Available > 0)
                            {
                                gotAny = true;
                                var ep = new IPEndPoint(IPAddress.Any, 0);
                                byte[] pkt = hs.Receive(ref ep);
                                if (pkt != null && pkt.Length > 0 && ep != null)
                                    MergeVehicleRecord(vehiclesByIp, ParseHsfzReply(ep.Address.ToString(), pkt));
                            }
                        }
                        catch { }
                    }
                    foreach (var ds in doipSocks)
                    {
                        try
                        {
                            if (ds.Available > 0)
                            {
                                gotAny = true;
                                var ep = new IPEndPoint(IPAddress.Any, 0);
                                byte[] pkt = ds.Receive(ref ep);
                                if (pkt != null && pkt.Length > 0 && ep != null)
                                    MergeVehicleRecord(vehiclesByIp, ParseDoipReply(ep.Address.ToString(), pkt));
                            }
                        }
                        catch { }
                    }
                    if (!gotAny)
                        Thread.Sleep(20);
                }
            }
            finally
            {
                foreach (var hs in hsfzSocks) { try { hs.Close(); } catch { } }
                foreach (var ds in doipSocks) { try { ds.Close(); } catch { } }
            }

            var vehicles = vehiclesByIp.Values
                .OrderBy(v => v["ip"].ToString(), StringComparer.OrdinalIgnoreCase)
                .ToList();

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["timeout_ms"] = effectiveTimeout,
                ["count"] = vehicles.Count,
                ["vehicles"] = vehicles
            };
        }

        private static UdpClient CreateBroadcastUdpClient(IPAddress bindAddr)
        {
            UdpClient client = null;
            try
            {
                client = new UdpClient(new IPEndPoint(bindAddr, 0));
                client.EnableBroadcast = true;
                client.Client.ReceiveTimeout = 200;
                // Disable Windows SIO_UDP_CONNRESET so ICMP Port Unreachable from unrelated LAN devices never aborts discovery
                try { client.Client.IOControl((IOControlCode)(-1744830452), new byte[] { 0, 0, 0, 0 }, null); } catch { }
                return client;
            }
            catch
            {
                if (client != null) { try { client.Close(); } catch { } }
                return null;
            }
        }

        private static Dictionary<string, object> ParseHsfzReply(string ip, byte[] pkt)
        {
            bool validHdr = pkt.Length >= 6 && pkt[4] == 0x00 && pkt[5] == 0x12;
            int payloadOff = pkt.Length >= 6 ? 6 : 0;
            int payloadCount = pkt.Length - payloadOff;
            if (validHdr)
            {
                uint declLen = ((uint)pkt[0] << 24) | ((uint)pkt[1] << 16) | ((uint)pkt[2] << 8) | pkt[3];
                if (declLen > 0 && declLen < (uint)payloadCount)
                    payloadCount = (int)declLen;
            }
            string rawText = ExtractPrintableAscii(pkt, payloadOff, payloadCount);
            string vin = "";
            string mac = "";
            string diagAddr = "";

            var mVin = HsfzVinRegex.Match(rawText);
            if (mVin.Success) vin = mVin.Groups[1].Value.ToUpperInvariant();

            var mMac = HsfzMacRegex.Match(rawText);
            if (mMac.Success) mac = FormatMacHex(mMac.Groups[1].Value);

            var mDiag = HsfzDiagAddrRegex.Match(rawText);
            if (mDiag.Success) diagAddr = "0x" + mDiag.Groups[1].Value.ToUpperInvariant();

            // Require at least one valid BMW identifier (vin/diagAddr/mac); reject empty/stray packets even with matching header bytes
            if (string.IsNullOrEmpty(vin) && string.IsNullOrEmpty(diagAddr) && string.IsNullOrEmpty(mac))
                return null;

            return new Dictionary<string, object>
            {
                ["ip"] = ip,
                ["protocol"] = "HSFZ",
                ["vin"] = vin,
                ["mac"] = mac,
                ["diag_addr"] = diagAddr,
                ["raw_text"] = rawText
            };
        }

        private static Dictionary<string, object> ParseDoipReply(string ip, byte[] pkt)
        {
            // ISO 13400-2 DoIP Vehicle Announcement / Identification Response (v1: 0x01 0xFE, v2: 0x02 0xFD, v3: 0x03 0xFC; min 8+32=40 bytes)
            if (pkt.Length < 40 || pkt[2] != 0x00 || pkt[3] != 0x04)
                return null;
            bool validVer = (pkt[0] == 0x01 && pkt[1] == 0xFE)
                         || (pkt[0] == 0x02 && pkt[1] == 0xFD)
                         || (pkt[0] == 0x03 && pkt[1] == 0xFC);
            if (!validVer)
                return null;
            uint payloadLen = ((uint)pkt[4] << 24) | ((uint)pkt[5] << 16) | ((uint)pkt[6] << 8) | pkt[7];
            if ((payloadLen != 32 && payloadLen != 33) || 8L + payloadLen > pkt.Length)
                return null;

            string vin = "";
            string rawVin = Encoding.ASCII.GetString(pkt, 8, 17).Trim('\0', ' ').ToUpperInvariant();
            if (ValidDoipVinRegex.IsMatch(rawVin)) vin = rawVin;

            ushort logicalAddr = (ushort)((pkt[25] << 8) | pkt[26]);
            // Treat unset 0x0000 logical address as empty so HSFZ DIAGADR is not blocked during MergeVehicleRecord
            string diagAddr = logicalAddr == 0 ? "" : $"0x{logicalAddr:X4}";

            string mac = string.Format(CultureInfo.InvariantCulture,
                "{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                pkt[27], pkt[28], pkt[29], pkt[30], pkt[31], pkt[32]);
            // ISO 13400-2 unset EID placeholders must not overwrite a real HSFZ MAC during MergeVehicleRecord
            if (mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF")
                mac = "";

            string rawText = $"DoIP VIN={vin} LOGADDR={diagAddr} EID={mac}";

            return new Dictionary<string, object>
            {
                ["ip"] = ip,
                ["protocol"] = "DoIP",
                ["vin"] = vin,
                ["mac"] = mac,
                ["diag_addr"] = diagAddr,
                ["raw_text"] = rawText
            };
        }

        private static void MergeVehicleRecord(
            Dictionary<string, Dictionary<string, object>> map,
            Dictionary<string, object> rec)
        {
            if (rec == null) return;
            string ip = (string)rec["ip"];
            if (!map.TryGetValue(ip, out var existing))
            {
                map[ip] = rec;
                return;
            }
            string existingProto = (string)existing["protocol"];
            string newProto = (string)rec["protocol"];
            if (!existingProto.Contains(newProto))
                existing["protocol"] = existingProto + "+" + newProto;
            if (string.IsNullOrEmpty((string)existing["vin"]) && !string.IsNullOrEmpty((string)rec["vin"]))
                existing["vin"] = rec["vin"];
            if (string.IsNullOrEmpty((string)existing["mac"]) && !string.IsNullOrEmpty((string)rec["mac"]))
                existing["mac"] = rec["mac"];
            if (string.IsNullOrEmpty((string)existing["diag_addr"]) && !string.IsNullOrEmpty((string)rec["diag_addr"]))
                existing["diag_addr"] = rec["diag_addr"];
            if (string.IsNullOrEmpty((string)existing["raw_text"]) && !string.IsNullOrEmpty((string)rec["raw_text"]))
                existing["raw_text"] = rec["raw_text"];
        }

        private static string ExtractPrintableAscii(byte[] data, int offset, int count)
        {
            var sb = new StringBuilder(Math.Max(0, count));
            int end = Math.Min(data.Length, offset + count);
            for (int i = offset; i < end; i++)
            {
                byte b = data[i];
                if (b >= 0x20 && b <= 0x7E) sb.Append((char)b);
            }
            return sb.ToString().Trim();
        }

        private static string FormatMacHex(string hex12)
        {
            if (string.IsNullOrEmpty(hex12) || hex12.Length != 12) return hex12 ?? "";
            string u = hex12.ToUpperInvariant();
            return $"{u.Substring(0, 2)}:{u.Substring(2, 2)}:{u.Substring(4, 2)}:{u.Substring(6, 2)}:{u.Substring(8, 2)}:{u.Substring(10, 2)}";
        }
    }
}
