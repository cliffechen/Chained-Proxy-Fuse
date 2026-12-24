using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace ChainedProxyFuse
{
    // ---------- 设置 ----------
    public class Settings
    {
        public string ExpectedIp = "";                       // 落地 IP（首次运行时由用户确认）
        public List<string> AllowIps = new List<string>();   // 允许直连的 IP（马来西亚服务器、直连 DNS）
        public string TunName = "singbox_tun";
        public int IntervalSec = 5;
        public int FailLimit = 2;
        public bool BypassUU = true;                         // UU 远程不受门禁/总闸限制（会用真实 IP 直连）
        public List<string> BypassApps = new List<string>(); // 其它不受限制的程序（完整路径）
        public bool AutoRecover = true;                      // 只是断了一下、IP 没变时自动恢复上网
        public bool NeedManual = false;                      // 这次断网期间出现过别的 IP，必须用户手动恢复（存盘，重启后仍有效）
        [ScriptIgnore] public List<string> TempIps = new List<string>();   // 临时放行、还没证实是前置服务器的 IP，不存盘
        public List<string> Allowed() { return AllowIps.Concat(TempIps).ToList(); }
    }

    // ---------- 自动恢复前要观察多久 ----------
    // 平时连续 3 次正常就行；30 分钟内每自动恢复过一次就翻倍，免得网络抽风时反复开关
    class RecoverPolicy
    {
        readonly List<DateTime> recent = new List<DateTime>();
        public int Need(DateTime now)
        {
            recent.RemoveAll(t => now - t > TimeSpan.FromMinutes(30));
            return Math.Min(60, 3 << Math.Min(recent.Count, 5));
        }
        public void Recovered(DateTime now) { recent.Add(now); }
    }

    static class Util
    {
        public static readonly string Dir = AppDomain.CurrentDomain.BaseDirectory;
        static readonly object logLock = new object();

        public static void Log(string msg)
        {
            try
            {
                lock (logLock)
                    File.AppendAllText(Path.Combine(Dir, "fuse.log"),
                        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + msg + Environment.NewLine, Encoding.UTF8);
            }
            catch { }
        }

        // 运行外部程序，返回标准输出；超时则杀掉
        public static string Run(string file, string args, int timeoutMs)
        {
            string err;
            return Run(file, args, timeoutMs, out err);
        }

        public static string Run(string file, string args, int timeoutMs, out string err)
        {
            err = null;
            try
            {
                var psi = new ProcessStartInfo(file, args)
                {
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8
                };
                using (var p = Process.Start(psi))
                {
                    var outTask = p.StandardOutput.ReadToEndAsync();
                    var errTask = p.StandardError.ReadToEndAsync();
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } err = "timeout"; return null; }
                    err = errTask.Result.Trim();
                    return outTask.Result;
                }
            }
            catch { return null; }
        }

        static readonly Regex Ipv4 = new Regex(@"^\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*$");
        public static string ParseIp(string s)
        {
            if (s == null) return null;
            var m = Ipv4.Match(s);
            return m.Success ? m.Groups[1].Value : null;
        }

        public static bool IsPrivateOrLocal(string ip)
        {
            IPAddress a;
            if (!IPAddress.TryParse(ip, out a)) return true;
            var b = a.GetAddressBytes();
            if (b.Length != 4) return true;
            return b[0] == 10 || b[0] == 127 || b[0] == 0 || b[0] >= 224 ||
                   (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
        }
    }

    // ---------- 读取 v2rayN 的实时状态（它启动后会删掉配置文件，所以看进程） ----------
    static class Live
    {
        class Conn { public string State, Local, Remote; public int Pid; }

        static List<Conn> Netstat()
        {
            var res = new List<Conn>();
            var text = Util.Run("netstat.exe", "-ano -p tcp", 8000);
            if (text == null) return res;
            foreach (var line in text.Split('\n'))
            {
                var t = line.Split(new[] { ' ', '\t', '\r' }, StringSplitOptions.RemoveEmptyEntries);
                int pid;
                if (t.Length >= 5 && t[0] == "TCP" && int.TryParse(t[4], out pid))
                    res.Add(new Conn { Local = t[1], Remote = t[2], State = t[3], Pid = pid });
            }
            return res;
        }

        static HashSet<int> Pids(string name)
        {
            return new HashSet<int>(Process.GetProcessesByName(name).Select(p => p.Id));
        }

        public static bool V2rayNRunning() { return Process.GetProcessesByName("v2rayN").Length > 0; }

        static int Port(string endpoint) { return int.Parse(endpoint.Substring(endpoint.LastIndexOf(':') + 1)); }

        // 主 xray 的本地 SOCKS 中继端口；找不到返回 0。
        // v2rayN 测速时会临时多开几个 xray，所以优先选 sing-box 正连着的那个端口。
        public static int RelayPort()
        {
            var xray = Pids("xray");
            if (xray.Count == 0) return 0;
            var sb = Pids("sing-box");
            var conns = Netstat();
            var listening = conns.Where(c => c.State == "LISTENING" && xray.Contains(c.Pid) && c.Local.StartsWith("127.0.0.1:"))
                                 .Select(c => Port(c.Local)).ToList();
            foreach (var c in conns)
                if (c.State == "ESTABLISHED" && sb.Contains(c.Pid) && c.Remote.StartsWith("127.0.0.1:") && listening.Contains(Port(c.Remote)))
                    return Port(c.Remote);
            return listening.Count > 0 ? listening[0] : 0;
        }

        // sing-box 正在直连的公网地址（马来西亚服务器等）
        public static List<string> SingBoxRemotes()
        {
            var sb = Pids("sing-box");
            var set = new HashSet<string>();
            if (sb.Count == 0) return new List<string>();
            foreach (var c in Netstat())
            {
                if (!sb.Contains(c.Pid)) continue;
                if (c.State != "ESTABLISHED" && c.State != "SYN_SENT") continue;
                var ip = c.Remote.Substring(0, c.Remote.LastIndexOf(':'));
                if (!Util.IsPrivateOrLocal(ip)) set.Add(ip);
            }
            return set.ToList();
        }

        // 虚拟网卡名（按描述识别）
        public static string TunName(string fallback)
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
                if (n.Description.IndexOf("sing-tun", StringComparison.OrdinalIgnoreCase) >= 0) return n.Name;
            return fallback;
        }

        // 不受门禁/总闸限制的程序：UU 远程（从它的服务注册表找安装目录）+ 用户手动加的
        public static List<string> BypassExes(Settings s)
        {
            var res = new List<string>();
            if (s.BypassUU)
            {
                try
                {
                    using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\GameViewerService"))
                    {
                        var m = Regex.Match(Convert.ToString(k == null ? null : k.GetValue("ImagePath")) ?? "", "^\\s*\"?([^\"]+?\\.exe)", RegexOptions.IgnoreCase);
                        if (m.Success)
                        {
                            var dir = Path.GetDirectoryName(m.Groups[1].Value);
                            foreach (var d in new[] { dir, Path.Combine(dir, "bin") })
                                if (Directory.Exists(d)) res.AddRange(Directory.GetFiles(d, "GameViewer*.exe"));
                        }
                    }
                }
                catch { }
            }
            foreach (var p in s.BypassApps) if (File.Exists(p) && !res.Contains(p)) res.Add(p);
            return res;
        }

        public static string RealIfaceIp(string tun)
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (n.Name == tun || n.Description.IndexOf("Tunnel", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                foreach (var u in n.GetIPProperties().UnicastAddresses)
                    if (u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) return u.Address.ToString();
            }
            return null;
        }
    }

    // ---------- Windows 防火墙（门禁）+ WFP（总闸、放行名单，见 Wfp.cs） ----------
    static class Fw
    {
        const string Grp = "ChainedProxyFuse";
        public const string LockName = "CPF-Lock";
        const string LegacyTripName = "CPF-Trip";   // 旧版本的总闸是防火墙规则

        static dynamic Pol() { return Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")); }

        public static bool FirewallOn()
        {
            try { dynamic p = Pol(); return p.FirewallEnabled[1] && p.FirewallEnabled[2] && p.FirewallEnabled[4]; }
            catch { return false; }
        }

        // keep：保留这个名字的规则（门禁要原地更新，不能先删）
        static void RemoveFwRules(string keep = null)
        {
            dynamic p = Pol();
            var names = new List<string>();
            foreach (dynamic r in (System.Collections.IEnumerable)p.Rules)
                if (Convert.ToString(r.Grouping) == Grp && (string)r.Name != keep) names.Add((string)r.Name);
            foreach (var n in names) p.Rules.Remove(n);
        }

        public static void RemoveAll()
        {
            RemoveFwRules();
            Wfp.RemoveAll();
        }

        public static bool TripEnabled()
        {
            if (Wfp.TripOn()) return true;
            try { dynamic p = Pol(); return (bool)p.Rules.Item(LegacyTripName).Enabled; } catch { return false; }
        }

        public static bool Exists(string name)
        {
            try { dynamic p = Pol(); var r = p.Rules.Item(name); return r != null; } catch { return false; }
        }

        public static void SetTrip(Settings s, bool on) { Wfp.SetTrip(on, s.Allowed()); }

        // 规则已经在就原地改，每一步都立即生效、始终拦着；先删后建的话，中间会有一瞬间没有门禁
        public static void Put(string name, string remote, string[] ifaces)
        {
            dynamic old = null;
            try { old = Pol().Rules.Item(name); } catch { }   // 没有这条规则
            if (old != null)
            {
                try
                {
                    old.RemoteAddresses = remote;
                    old.Interfaces = ifaces == null ? null : ifaces.Cast<object>().ToArray();
                    old.Direction = 2; old.Action = 0; old.Protocol = 256; old.Profiles = 0x7FFFFFFF; old.Enabled = true;
                    return;
                }
                catch (Exception ex) { Util.Log("原地更新门禁失败，改为重建: " + ex.Message); Pol().Rules.Remove(name); }
            }
            Add(name, remote, ifaces);
        }

        static void Add(string name, string remote, string[] ifaces)
        {
            dynamic r = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));
            r.Name = name; r.Grouping = Grp; r.Direction = 2; r.Action = 0; r.Protocol = 256;
            r.Profiles = 0x7FFFFFFF; r.RemoteAddresses = remote;
            if (ifaces != null) r.Interfaces = ifaces.Cast<object>().ToArray();
            r.Enabled = true;
            Pol().Rules.Add(r);
        }

        // 建立/刷新门禁和放行名单；保留“总闸”当前的开关状态（白名单变了总闸也要重建）
        public static void Build(Settings s)
        {
            bool trip = TripEnabled();
            string tun = Live.TunName(s.TunName);
            var ifaces = new List<string>();   // 真实网卡（门禁）
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (n.Name == tun || n.Description.IndexOf("sing-tun", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                ifaces.Add(n.Name);
            }
            Put(LockName, RemoteBlocked(s.Allowed()), ifaces.Count > 0 ? ifaces.ToArray() : null);
            var bypass = Live.BypassExes(s);
            Wfp.Apply(bypass, trip, s.Allowed());
            RemoveFwRules(LockName);   // 清掉旧版本留下的总闸规则：等 WFP 总闸接上了再删
            Util.Log("防火墙规则已刷新。放行 IP: " + string.Join(",", s.Allowed()) + "；受限网卡: " + string.Join(",", ifaces) +
                     "；不受限程序: " + (bypass.Count == 0 ? "无" : string.Join(",", bypass.Select(Path.GetFileName).Distinct())));
        }

        static uint ToU(string s)
        {
            var b = IPAddress.Parse(s).GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }
        static string FromU(long u) { return ((u >> 24) & 255) + "." + ((u >> 16) & 255) + "." + ((u >> 8) & 255) + "." + (u & 255); }

        // IPv6：只放行 ::1、::ffff:0:0/96（IPv4 映射地址，由 IPv4 规则管）、fc00::/7、fe80::/10、ff00::/8，其余公网 IPv6 全封
        public static readonly string[][] BlockedV6 =
        {
            new[] { "0:0:0:0:0:0:0:2", "0:0:0:0:0:fffe:ffff:ffff" },
            new[] { "0:0:0:0:1:0:0:0", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" },
            new[] { "fe00::", "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff" },
            new[] { "fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" },
        };

        // 防火墙规则要的是要封的地址：用区间表示“全部地址 减去 白名单”
        static string RemoteBlocked(IEnumerable<string> ips)
        {
            var parts = BlockedV4(ips).Select(r => Range(r[0], r[1])).ToList();
            parts.AddRange(BlockedV6.Select(r => r[0] + "-" + r[1]));
            return string.Join(",", parts);
        }

        // “全部 IPv4 减去 局域网/阿里 DNS/白名单”，返回 [起, 止] 区间
        public static List<uint[]> BlockedV4(IEnumerable<string> ips)
        {
            var allow = new List<uint[]>();
            Action<string, string> a = (s, e) => allow.Add(new[] { ToU(s), ToU(e) });
            a("0.0.0.0", "0.0.0.0"); a("127.0.0.0", "127.255.255.255"); a("10.0.0.0", "10.255.255.255");
            a("172.16.0.0", "172.31.255.255"); a("192.168.0.0", "192.168.255.255"); a("169.254.0.0", "169.254.255.255");
            a("224.0.0.0", "239.255.255.255"); a("255.255.255.255", "255.255.255.255");
            a("223.5.5.5", "223.5.5.5"); a("223.6.6.6", "223.6.6.6");
            foreach (var ip in ips) { IPAddress x; if (IPAddress.TryParse(ip, out x) && x.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) a(ip, ip); }
            allow.Sort((p, q) => p[0].CompareTo(q[0]));

            var res = new List<uint[]>();
            long cursor = 0;
            foreach (var r in allow)
            {
                if (r[0] > cursor) res.Add(new[] { (uint)cursor, r[0] - 1 });
                if ((long)r[1] + 1 > cursor) cursor = (long)r[1] + 1;
            }
            if (cursor <= uint.MaxValue) res.Add(new[] { (uint)cursor, uint.MaxValue });
            return res;
        }
        static string Range(long s, long e) { return s == e ? FromU(s) : FromU(s) + "-" + FromU(e); }
    }

    // ---------- 出口 IP 检测（用系统自带 curl） ----------
    static class Probe
    {
        public static readonly string Curl = Path.Combine(Environment.SystemDirectory, "curl.exe");   // 写全路径：总闸要按路径给它开缝
        static int n;
        static readonly string[] Urls = { "http://api.ipify.org", "http://ipv4.icanhazip.com", "http://ifconfig.me/ip" };
        static string Url() { return Urls[(n++) % Urls.Length]; }

        // 经代理链（xray 中继端口）看到的出口 IP。
        // 注意不能加 --noproxy *：它会连 --socks5-hostname 一起禁用，curl 就直接出门了。
        public static string ViaRelay(int port, out string err)
        {
            return Util.ParseIp(Util.Run(Curl, "-sS -m 6 --socks5-hostname 127.0.0.1:" + port + " " + Url(), 10000, out err));
        }
        // 不指定代理，走系统路由（也就是浏览器走的那条路）
        public static string ViaSystem()
        {
            return Util.ParseIp(Util.Run(Curl, "-s -m 6 --noproxy * " + Url(), 10000));
        }
        // 断网时验证浏览器那条路：总闸给 curl 临时开条缝。域名解析可能也被总闸拦着，所以再备一个不用解析的地址
        public static string ViaSystemWhileTripped()
        {
            var ip = ViaSystem();
            if (ip != null) return ip;
            var m = Regex.Match(Util.Run(Curl, "-s -m 6 --noproxy * https://1.1.1.1/cdn-cgi/trace", 10000) ?? "", @"^ip=(\S+)", RegexOptions.Multiline);
            return m.Success ? Util.ParseIp(m.Groups[1].Value) : null;
        }
        // 强行绑定到真实网卡出门，门禁生效时必须失败
        public static string ViaRealNic(string ip)
        {
            return Util.ParseIp(Util.Run(Curl, "-s -m 5 --noproxy * --interface " + ip + " " + Url(), 9000));
        }
        public static string Country(int port)
        {
            var s = Util.Run(Curl, "-s -m 6 --socks5-hostname 127.0.0.1:" + port + " \"http://ip-api.com/line/?fields=country\"", 10000);
            return s == null ? "" : s.Trim();
        }
    }

    // ---------- 托盘程序 ----------
    enum St { Waiting, Ok, Tripped, Paused }

    class Tray : ApplicationContext
    {
        readonly Settings S;
        readonly string cfgPath = Path.Combine(Util.Dir, "fuse-config.json");
        readonly NotifyIcon ni = new NotifyIcon();
        readonly Control ui = new Control();
        readonly ToolStripMenuItem miStatus = new ToolStripMenuItem(), miRecover = new ToolStripMenuItem("恢复上网"),
            miPause = new ToolStripMenuItem("暂停保护（可正常上网，但不受保护）"), miResume = new ToolStripMenuItem("恢复保护"),
            miAuto = new ToolStripMenuItem("开机自动启动"), miAutoRecover = new ToolStripMenuItem("网络恢复后自动接回（仅当 IP 没变）");
        readonly AutoResetEvent kick = new AutoResetEvent(false);
        readonly object fwLock = new object();
        volatile bool quitting;
        volatile St st = St.Waiting;   // 界面线程和巡逻线程都会改：改之前先拿 fwLock
        string reason = "";
        int fails, goodStreak, tempTicks;
        bool recoverReady, askedFirstRun, tripFailed;
        volatile bool reidentify;      // 用户点了“重新识别”；确认新 IP 之前旧的照样在用，保护不中断
        readonly RecoverPolicy policy = new RecoverPolicy();
        readonly Dictionary<string, DateTime> rejected = new Dictionary<string, DateTime>();   // 临时放行后没用的 IP -> 多久之内不再试
        string lastHoldLog;
        string lastProbeLog;
        System.Threading.Timer netDebounce;
        readonly System.Windows.Forms.Timer iconTimer = new System.Windows.Forms.Timer { Interval = 5000 };
        bool iconLost;
        int manualCheck;   // 1 = 用户点了“立即检测”，下一轮巡逻结束后要把结果弹出来

        public Tray()
        {
            ui.CreateControl(); var h = ui.Handle;
            S = Load();

            miRecover.Click += (o, e) => Recover(false);
            miPause.Click += (o, e) => Pause();
            miResume.Click += (o, e) => Resume();
            miAuto.Click += (o, e) => ToggleAuto();
            miAutoRecover.Click += (o, e) => { S.AutoRecover = !S.AutoRecover; Save(); Util.Log("自动恢复: " + (S.AutoRecover ? "开" : "关")); RefreshUi(); kick.Set(); };
            var menu = new ContextMenuStrip();
            miStatus.Enabled = false;
            menu.Items.Add(miStatus); menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miRecover); menu.Items.Add(miPause); menu.Items.Add(miResume); menu.Items.Add(new ToolStripSeparator());
            AddItem(menu, "立即检测", CheckNow);
            AddItem(menu, "模拟泄漏测试（真实网卡应该出不去）", () => ThreadPool.QueueUserWorkItem(_ => LeakTest(true)));
            AddItem(menu, "重新识别落地 IP", Reidentify);
            AddItem(menu, "打开日志", () => { try { Process.Start("notepad.exe", Path.Combine(Util.Dir, "fuse.log")); } catch { } });
            menu.Items.Add(miAutoRecover); menu.Items.Add(miAuto); menu.Items.Add(new ToolStripSeparator());
            AddItem(menu, "退出（会解除保护）", Quit);
            ni.ContextMenuStrip = menu; ni.Visible = true;
            ni.DoubleClick += (o, e) => ni.ShowBalloonTip(4000, "链式代理保险丝", miStatus.Text, ToolTipIcon.Info);
            menu.Opening += (o, e) => { miAuto.Checked = AutoOn(); miAutoRecover.Checked = S.AutoRecover; RefreshUi(); };
            iconTimer.Tick += (o, e) => EnsureIcon(); iconTimer.Start();

            // 启动：建立门禁；若上次是“已断网”则保持断网
            try { ProtectOn(); }
            catch (Exception ex) { Util.Log("建立门禁失败: " + ex.Message); reason = "建立防火墙规则失败: " + ex.Message; }
            if (Fw.TripEnabled()) { st = St.Tripped; reason = "上次断网后尚未恢复"; }
            RefreshUi();
            ThreadPool.QueueUserWorkItem(_ => FixTask(TaskName));

            NetworkChange.NetworkAddressChanged += (o, e) => { if (netDebounce != null) netDebounce.Dispose(); netDebounce = new System.Threading.Timer(_ => SafeBuild(), null, 2000, Timeout.Infinite); };
            var t = new Thread(Loop) { IsBackground = true }; t.Start();
        }

        static void AddItem(ContextMenuStrip m, string text, Action a)
        {
            var it = new ToolStripMenuItem(text); it.Click += (o, e) => a(); m.Items.Add(it);
        }

        Settings Load()
        {
            try { if (File.Exists(cfgPath)) return new JavaScriptSerializer().Deserialize<Settings>(File.ReadAllText(cfgPath, Encoding.UTF8)) ?? new Settings(); }
            catch (Exception ex) { Util.Log("读取设置失败，按首次运行处理: " + ex.Message); }
            return new Settings();
        }
        void Save() { try { File.WriteAllText(cfgPath, new JavaScriptSerializer().Serialize(S), Encoding.UTF8); } catch { } }

        void SafeBuild() { lock (fwLock) { if (st == St.Paused || quitting) return; try { Fw.Build(S); } catch (Exception ex) { Util.Log("刷新防火墙失败: " + ex.Message); } } }
        void ProtectOn() { S.TunName = Live.TunName(S.TunName); lock (fwLock) { Fw.Build(S); } }

        // ---------- 状态与界面 ----------
        void SetState(St s, string why)
        {
            if (st != s || reason != why) Util.Log("状态: " + s + " - " + why);
            st = s; reason = why; RefreshUi();
        }

        string StatusText(out Color c)
        {
            switch (st)
            {
                case St.Ok: c = Color.LimeGreen; return "正常 · 出口 " + S.ExpectedIp;
                case St.Tripped:
                    c = Color.Red;
                    if (tripFailed) return "断网失败，网络可能还通着，正在重试：" + reason;
                    return "已断网：" + reason + (!recoverReady ? "" : AutoNow() ? "（落地 IP 已恢复，确认稳定后自动接回）" : "（落地 IP 已恢复，可点“恢复上网”）");
                case St.Paused: c = Color.Gray; return "已暂停保护（不受保护）";
                default: c = Color.Gold; return "等待/检查中：" + reason;
            }
        }

        // 这次断网能不能自动恢复：出现过别的 IP 就一定要人来确认
        bool AutoNow() { return S.AutoRecover && !S.NeedManual; }

        void RefreshUi()
        {
            if (quitting) return;
            ui.BeginInvoke((Action)(() =>
            {
                Color c; string text = StatusText(out c);
                miStatus.Text = text.Length > 120 ? text.Substring(0, 120) : text;
                ni.Text = ("保险丝 · " + text).Substring(0, Math.Min(60, ("保险丝 · " + text).Length));
                miRecover.Enabled = st == St.Tripped && recoverReady;
                miPause.Visible = st != St.Paused; miResume.Visible = st == St.Paused;
                var old = ni.Icon; ni.Icon = MakeIcon(c); if (old != null) old.Dispose();
            }));
        }

        static Icon MakeIcon(Color c)
        {
            using (var bmp = new Bitmap(16, 16))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                    using (var b = new SolidBrush(c)) g.FillEllipse(b, 1, 1, 14, 14);
                    g.DrawEllipse(Pens.Black, 1, 1, 13, 13);
                }
                var hIcon = bmp.GetHicon();
                var ic = (Icon)Icon.FromHandle(hIcon).Clone();
                NativeDestroy(hIcon);
                return ic;
            }
        }
        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr h);
        static void NativeDestroy(IntPtr h) { DestroyIcon(h); }

        // 开机自启时本工具可能比任务栏先起来，或者 explorer 中途重启过，图标就没加上去
        // （WinForms 不检查 Shell_NotifyIcon 的返回值），程序在后台照常保护，却没有图标、点 exe 也没反应。
        // 所以定时用一个空的“修改”问任务栏这个图标在不在，不在就重新加。
        [StructLayout(LayoutKind.Explicit, Size = 976)]   // NOTIFYICONDATAW（x64），只用到前三个字段
        struct IconData { [FieldOffset(0)] public int size; [FieldOffset(8)] public IntPtr hwnd; [FieldOffset(16)] public int id; }
        [DllImport("shell32.dll")] static extern bool Shell_NotifyIconW(int msg, ref IconData d);
        const int NIM_MODIFY = 1;
        // NotifyIcon 不公开它的窗口句柄和图标 ID，只能反射拿
        static readonly FieldInfo NiWindow = typeof(NotifyIcon).GetField("window", BindingFlags.Instance | BindingFlags.NonPublic),
                                  NiId = typeof(NotifyIcon).GetField("id", BindingFlags.Instance | BindingFlags.NonPublic);

        void EnsureIcon()
        {
            if (quitting || ni.Icon == null || NiWindow == null || NiId == null) return;
            var w = NiWindow.GetValue(ni) as NativeWindow;
            if (w == null || w.Handle == IntPtr.Zero) return;
            var d = new IconData { size = Marshal.SizeOf(typeof(IconData)), hwnd = w.Handle, id = (int)NiId.GetValue(ni) };
            if (Shell_NotifyIconW(NIM_MODIFY, ref d)) { iconLost = false; return; }
            if (!iconLost) { iconLost = true; Util.Log("托盘图标不在任务栏上，重新添加"); }
            ni.Visible = false; ni.Visible = true;
        }

        void Balloon(string title, string text, ToolTipIcon icon)
        {
            ui.BeginInvoke((Action)(() => ni.ShowBalloonTip(8000, title, text, icon)));
        }

        // ---------- 动作 ----------
        // ipWrong：看到了别的出口 IP（不只是不通），这种要用户手动恢复
        void Trip(string why, bool ipWrong)
        {
            lock (fwLock)
            {
                if (st == St.Paused || quitting) return;   // 检测途中用户点了暂停/退出
                if (S.NeedManual != ipWrong) { S.NeedManual = ipWrong; Save(); }
                recoverReady = false; goodStreak = 0; tripFailed = false;
                SetState(St.Tripped, why);
                HoldTrip();
            }
            if (!tripFailed) Balloon("已断网！", why, ToolTipIcon.Error);
            try { System.Media.SystemSounds.Hand.Play(); } catch { }
        }

        // 确保总闸真的拉下了；没成功就如实显示，下一轮巡逻再试
        void HoldTrip()
        {
            lock (fwLock)
            {
                if (st != St.Tripped || quitting) return;
                string err = null;
                if (!Wfp.TripOn())
                {
                    try { if (!Fw.Exists(Fw.LockName)) Fw.Build(S); Fw.SetTrip(S, true); if (!Wfp.TripOn()) err = "规则没有生效"; }
                    catch (Exception ex) { err = ex.Message; }
                }
                bool failed = err != null;
                if (failed == tripFailed) return;
                tripFailed = failed; RefreshUi();
                Util.Log(failed ? "拉闸失败，会继续重试: " + err : "重试拉闸成功");
                if (failed) Balloon("断网失败！", "网络可能还通着，请先手动断开网络。程序会继续重试。", ToolTipIcon.Error);
            }
        }

        // 返回是否恢复了
        bool Recover(bool auto)
        {
            lock (fwLock)
            {
                if (st != St.Tripped || !recoverReady || (auto && !AutoNow())) return false;   // 点下去之前情况可能又变了
                try { Fw.SetTrip(S, false); }
                catch (Exception ex) { Util.Log("恢复失败: " + ex.Message); Balloon("恢复失败", ex.Message, ToolTipIcon.Error); return false; }
                if (S.NeedManual) { S.NeedManual = false; Save(); }
                recoverReady = false; tripFailed = false; fails = 0; goodStreak = 0;
                SetState(St.Ok, auto ? "自动恢复" : "手动恢复");
            }
            if (!auto) Util.Log("用户点击恢复上网");
            return true;
        }

        void Pause()
        {
            if (MessageBox.Show("暂停后会撤掉所有防火墙保护，电脑可以不经代理直接上网，真实 IP 可能暴露。\n\n确定暂停吗？",
                "暂停保护", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            lock (fwLock)
            {
                try { Fw.RemoveAll(); } catch (Exception ex) { Util.Log("撤销规则失败: " + ex.Message); }
                SetState(St.Paused, "用户暂停");
            }
        }

        void Resume()
        {
            lock (fwLock)
            {
                try { ProtectOn(); }
                catch (Exception ex) { Util.Log("建立门禁失败: " + ex.Message); Balloon("恢复保护失败", ex.Message, ToolTipIcon.Error); return; }
                fails = 0;
                SetState(St.Waiting, "已恢复保护，等待检测");
            }
            kick.Set();
        }

        void Reidentify()
        {
            if (st == St.Paused) { Balloon("重新识别落地 IP", "保护已暂停，不会检测。先点“恢复保护”。", ToolTipIcon.Warning); return; }
            reidentify = true;
            Balloon("重新识别落地 IP", "正在检测，查到后会请你确认。确认之前仍按原来的 IP 保护。", ToolTipIcon.Info);
            kick.Set();
        }

        void Quit()
        {
            if (MessageBox.Show("退出后会撤掉所有防火墙保护。确定退出吗？", "退出", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            quitting = true;
            try { lock (fwLock) Fw.RemoveAll(); } catch { }
            Util.Log("用户退出，规则已撤销");
            ni.Visible = false; kick.Set();
            ExitThread();
            Environment.Exit(0);
        }

        const string TaskName = "ChainedProxyFuse";
        static bool AutoOn() { return Util.Run("schtasks.exe", "/Query /TN " + TaskName, 8000) != null && Util.Run("schtasks.exe", "/Query /TN " + TaskName, 8000).Contains(TaskName); }
        void ToggleAuto()
        {
            if (AutoOn()) Util.Run("schtasks.exe", "/Delete /TN " + TaskName + " /F", 8000);
            else { var err = CreateTask(TaskName); if (err != "") Util.Log("设置开机自启失败: " + err); }
        }

        // schtasks 命令行建的任务带着任务计划的默认值：用电池时不启动、拔掉电源就停、运行 72 小时就停。
        // 笔记本一拔电源保险丝就没了（门禁和总闸还在，但没人看出口 IP、也不会拉闸），命令行参数又改不了这几项，只能用 XML 建
        static string TaskXml()
        {
            var user = SecurityElement.Escape(System.Security.Principal.WindowsIdentity.GetCurrent().Name);
            return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" +
                "<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + user + "</UserId></LogonTrigger></Triggers>" +
                "<Principals><Principal id=\"Author\"><UserId>" + user + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>" +
                "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" +
                "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><Enabled>true</Enabled><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>" +
                "<Actions Context=\"Author\"><Exec><Command>\"" + SecurityElement.Escape(Application.ExecutablePath) + "\"</Command></Exec></Actions></Task>";
        }

        // 建（或覆盖）任务；成功返回 ""，失败返回原因
        static string CreateTask(string name)
        {
            var tmp = Path.Combine(Path.GetTempPath(), "ChainedProxyFuse-task.xml");
            try
            {
                File.WriteAllText(tmp, TaskXml(), Encoding.Unicode);   // 声明的是 UTF-16，文件也得是
                string err;
                var o = Util.Run("schtasks.exe", "/Create /XML \"" + tmp + "\" /TN " + name + " /F", 8000, out err);
                return o == null ? (err ?? "schtasks 运行失败") : err;
            }
            catch (Exception ex) { return ex.Message; }
            finally { try { File.Delete(tmp); } catch { } }
        }

        // 旧版本建的任务还是那几个默认值：启动时（本程序有管理员权限）发现就照新设置重建
        static void FixTask(string name)
        {
            var xml = Util.Run("schtasks.exe", "/Query /TN " + name + " /XML", 8000);
            if (xml == null || !xml.Contains("<Task")) return;   // 没设开机自启
            if (xml.Contains("<DisallowStartIfOnBatteries>false<") && xml.Contains("<StopIfGoingOnBatteries>false<") && xml.Contains("<ExecutionTimeLimit>PT0S<")) return;
            var err = CreateTask(name);
            Util.Log(err == "" ? "开机自启任务已更新：用电池也启动、拔电源不停、不限运行时长" : "更新开机自启任务失败: " + err);
        }

        void LeakTest(bool show)
        {
            var ip = Live.RealIfaceIp(S.TunName);
            string msg; bool leaked = false;
            if (ip == null) msg = "找不到真实网卡的 IP，无法测试。";
            else
            {
                var r = Probe.ViaRealNic(ip);
                leaked = r != null;
                msg = leaked ? "危险！强行从真实网卡出门成功了，对方看到的是 " + r + "。门禁没有生效，请检查防火墙是否被其它软件接管。"
                             : "通过：强行从真实网卡（" + ip + "）出门被拦住了。";
            }
            Util.Log("泄漏自检: " + msg);
            if (show || leaked)
                ui.BeginInvoke((Action)(() => MessageBox.Show(msg, "泄漏自检", MessageBoxButtons.OK, leaked ? MessageBoxIcon.Error : MessageBoxIcon.Information)));
        }

        // 前置服务器可能换 IP，不放行就永远连不上。但 sing-box 直连的不一定是前置服务器（误切到“直连”时什么网站都有），
        // 所以只在代理链不通时才试：先临时放行，通了才记进白名单，一直不通就撤掉。
        void TryNewFronts()
        {
            if (S.TempIps.Count > 0) { if (++tempTicks >= 6) DropTemp(); return; }
            var now = DateTime.UtcNow;
            var fresh = Live.SingBoxRemotes().Where(x => !S.AllowIps.Contains(x) && !(rejected.ContainsKey(x) && rejected[x] > now)).ToList();
            if (fresh.Count == 0 || fresh.Count > 3) return;   // 一下冒出很多地址，多半是切到了“直连”
            S.TempIps = fresh; tempTicks = 0;
            Util.Log("代理链不通，临时放行新地址试试: " + string.Join(",", fresh));
            SafeBuild();
        }

        void ConfirmTemp()
        {
            if (S.TempIps.Count == 0) return;
            var remotes = Live.SingBoxRemotes();
            var good = S.TempIps.Where(remotes.Contains).ToList();
            bool rebuild = good.Count < S.TempIps.Count;
            S.AllowIps = S.AllowIps.Concat(good).ToList(); S.TempIps = new List<string>();
            if (good.Count > 0) { Save(); Util.Log("学到放行地址: " + string.Join(",", good)); }
            if (rebuild) SafeBuild();
        }

        void DropTemp()
        {
            if (S.TempIps.Count == 0) return;
            foreach (var ip in S.TempIps) rejected[ip] = DateTime.UtcNow.AddMinutes(5);
            Util.Log("撤销临时放行: " + string.Join(",", S.TempIps));
            S.TempIps = new List<string>();
            SafeBuild();
        }

        // 只 kick 一下的话，状态没变就什么都看不到，像是“点了没反应”：先说一声在查，查完把结果弹出来
        void CheckNow()
        {
            if (st == St.Paused) { Balloon("立即检测", "保护已暂停，不会检测。先点“恢复保护”。", ToolTipIcon.Warning); return; }
            Interlocked.Exchange(ref manualCheck, 1);
            Balloon("立即检测", "正在检测出口 IP，请稍候…", ToolTipIcon.Info);
            kick.Set();
        }

        // ---------- 巡逻循环 ----------
        void Loop()
        {
            if (!Fw.FirewallOn()) { Balloon("防火墙没开", "Windows 防火墙处于关闭状态，保护不会生效！", ToolTipIcon.Warning); Util.Log("警告：Windows 防火墙未开启"); }
            bool leakChecked = false;
            while (!quitting)
            {
                // 在这一轮开始前取走标记：点击时若正好在巡逻中途，结果留给下一轮（kick 会让它马上开始）
                bool manual = Interlocked.Exchange(ref manualCheck, 0) == 1;
                string error = null;
                try { Tick(ref leakChecked); } catch (Exception ex) { error = ex.Message; Util.Log("巡逻异常: " + ex.Message); }
                if (manual && !quitting)
                {
                    Color c; var text = error != null ? "检测出错：" + error : StatusText(out c);
                    Util.Log("立即检测: " + text);
                    Balloon("检测结果", text, st == St.Ok && error == null ? ToolTipIcon.Info : st == St.Tripped || error != null ? ToolTipIcon.Error : ToolTipIcon.Warning);
                }
                kick.WaitOne(Math.Max(2, S.IntervalSec) * 1000);
            }
        }

        void Tick(ref bool leakChecked)
        {
            if (st == St.Paused) return;
            HoldTrip();
            // 总闸明明拉着却显示别的状态：以总闸为准，不能亮着绿灯却上不了网
            lock (fwLock) { if (st != St.Tripped && st != St.Paused && !quitting && Wfp.TripOn()) { recoverReady = false; goodStreak = 0; SetState(St.Tripped, "总闸还没恢复"); } }

            int port = Live.RelayPort();
            string err = null;
            string ip = port == 0 ? null : Probe.ViaRelay(port, out err);
            if (st == St.Paused || quitting) return;   // 检测要几秒，途中可能点了暂停
            if (st != St.Ok)
            {
                string line = "检测(" + st + ") 中继端口=" + port + " 结果=" + (ip ?? "失败 " + err);
                if (line != lastProbeLog) { Util.Log(line); lastProbeLog = line; }
            }

            if (port == 0 && st != St.Tripped) reason = Live.V2rayNRunning() ? "v2rayN 在运行，但没找到代理链" : "v2rayN 没运行";

            if (ip != null && (reidentify || (S.ExpectedIp == "" && !askedFirstRun))) { reidentify = false; askedFirstRun = true; FirstRun(port, ip); }
            if (S.ExpectedIp == "")
            {
                if (ip != null) { ConfirmTemp(); return; }
                if (port != 0) TryNewFronts();
                if (st != St.Tripped) Move(St.Waiting, port == 0 ? "请先启动 v2rayN" : "等待检测");
                return;
            }

            if (ip == S.ExpectedIp)
            {
                fails = 0; ConfirmTemp();
                if (st == St.Tripped) { TryRecover(); return; }
                // 正常状态：再看一眼浏览器走的那条路
                var sys = Probe.ViaSystem();
                if (sys != null && sys != S.ExpectedIp) { Trip("系统出口 IP 不是落地 IP：" + sys + "（应为 " + S.ExpectedIp + "）", true); return; }
                Move(St.Ok, "正常");
                if (st == St.Ok && !leakChecked) { leakChecked = true; LeakTest(false); }
            }
            else if (ip != null)
            {
                DropTemp();
                if (st != St.Tripped) Trip("出口 IP 变了：" + ip + "（应为 " + S.ExpectedIp + "）", true);
                else SawWrongIp(ip);
            }
            else
            {
                fails++; goodStreak = 0;
                if (recoverReady) { recoverReady = false; RefreshUi(); }   // 又不通了，不能再说“可恢复”
                if (port != 0) TryNewFronts();
                if (st == St.Ok && fails >= S.FailLimit) Trip(port == 0 ? "v2rayN/代理链消失" : "落地 IP 不通", false);
                else if (st == St.Waiting) Move(St.Waiting, reason == "" ? "等待代理链" : reason);
            }
        }

        // 巡逻线程改状态用这个：检测途中用户可能点了暂停，不能把“已暂停”盖成“正常”
        void Move(St s, string why) { lock (fwLock) { if (st != St.Paused && !quitting) SetState(s, why); } }

        // 断网期间看到了别的 IP：这次必须用户自己确认后恢复
        void SawWrongIp(string ip)
        {
            lock (fwLock)
            {
                goodStreak = 0; recoverReady = false;
                if (!S.NeedManual) { S.NeedManual = true; Save(); Util.Log("断网期间出口 IP 变成 " + ip + "，这次需要手动恢复"); }
            }
            RefreshUi();
        }

        // 断网后落地 IP 又通了：观察够久，再验证浏览器走的那条路，都对才自动接回
        void TryRecover()
        {
            goodStreak++;
            if (goodStreak >= 3 && !recoverReady)
            {
                recoverReady = true; RefreshUi();
                int more = policy.Need(DateTime.UtcNow);
                Util.Log("落地 IP 已连续 3 次检测正常，" + (AutoNow() ? "连续 " + more + " 次后自动恢复" : "等待用户点“恢复上网”"));
                if (!AutoNow()) Balloon("落地 IP 已恢复", "已稳定约 15 秒。右键托盘图标点“恢复上网”。", ToolTipIcon.Info);
            }
            if (!AutoNow() || goodStreak < policy.Need(DateTime.UtcNow)) return;

            string sys = null, err = null;
            try
            {
                lock (fwLock) { if (st != St.Tripped || quitting) return; Wfp.SetProbeHole(true, Probe.Curl); }
                sys = Probe.ViaSystemWhileTripped();
            }
            catch (Exception ex) { err = ex.Message; }
            finally { try { lock (fwLock) Wfp.SetProbeHole(false, Probe.Curl); } catch (Exception ex) { Util.Log("关闭检测通道失败: " + ex.Message); } }

            if (sys == null)
            {
                var line = "暂不自动恢复：浏览器那条路还没验证通过" + (err == null ? "" : "（" + err + "）");
                if (line != lastHoldLog) { Util.Log(line); lastHoldLog = line; }
                return;
            }
            if (sys != S.ExpectedIp) { SawWrongIp(sys); return; }
            if (!Recover(true)) return;
            lastHoldLog = null; policy.Recovered(DateTime.UtcNow);
            Balloon("已自动恢复上网", "刚才网络断了一下，落地 IP 没有变：" + S.ExpectedIp, ToolTipIcon.Info);
        }

        void FirstRun(int port, string ip)
        {
            var country = Probe.Country(port);
            ui.BeginInvoke((Action)(() =>
            {
                var r = MessageBox.Show("当前通过代理链看到的出口 IP 是：\n\n    " + ip + "  " + country + "\n\n这个就是你的落地 IP（代理链最后一跳）吗？\n点“是”后，以后这个 IP 一变或不通，就会断网。",
                    "首次设置", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (r == DialogResult.Yes)
                {
                    lock (fwLock) { S.ExpectedIp = ip; S.NeedManual = false; fails = 0; goodStreak = 0; recoverReady = false; rejected.Clear(); Save(); }
                    Util.Log("记住落地 IP: " + ip); RefreshUi();
                    if (!AutoOn() && MessageBox.Show("要设置开机自动启动吗？（推荐，否则重启后没有断网保护）", "开机启动", MessageBoxButtons.YesNo) == DialogResult.Yes) ToggleAuto();
                    kick.Set();
                }
            }));
        }
    }

    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            // 紧急恢复脚本调用：撤掉所有规则（含 WFP）后退出
            if (args.Length > 0 && args[0].Equals("/cleanup", StringComparison.OrdinalIgnoreCase))
            {
                try { Fw.RemoveAll(); Util.Log("紧急恢复：规则已全部撤销"); } catch (Exception ex) { Util.Log("紧急恢复失败: " + ex.Message); }
                return;
            }
            bool created;
            using (var m = new Mutex(true, "ChainedProxyFuse.Single", out created))
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                // 已经有一个在运行（比如开机自启的那个）：要说一声，不能悄悄退出，否则看起来就是“点了没反应”
                if (!created)
                {
                    MessageBox.Show("保险丝已经在运行了。\n\n图标在任务栏右下角；没看到的话，点“^”展开隐藏的图标。",
                        "链式代理保险丝", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                Application.Run(new Tray());
            }
        }
    }
}
