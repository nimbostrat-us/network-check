// AI disclosure: This file was written with AI. Read it before you use it at work.
// A small SNMPv3 reader: SHA sign-in, AES-128 encryption. It can only read (GetBulk). There is no code here to change a device.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

public sealed class Snmp3 : IDisposable
{
    readonly UdpClient udp;
    readonly byte[] user, authKey, privKey;
    byte[] engine = new byte[0];
    int boots, time, id;
    DateTime clock = DateTime.UtcNow;
    static readonly RandomNumberGenerator Random = RandomNumberGenerator.Create();

    public Snmp3(string address, int port, string userName, string password)
    {
        if (password.Length < 8) throw new ArgumentException("An SNMPv3 password has at least 8 characters.");
        udp = new UdpClient();
        udp.Connect(IPAddress.Parse(address), port);
        udp.Client.ReceiveTimeout = 3000;
        id = new System.Random().Next(1000, 1000000);
        user = Encoding.UTF8.GetBytes(userName);
        // The first question is unsigned. Its answer only names the device's engine and clock.
        Ask(0, true, null);
        if (engine.Length == 0) throw new Exception("The device did not introduce itself.");
        authKey = Key(password, engine);
        privKey = new byte[16];
        Array.Copy(authKey, privKey, 16);
    }

    public void Dispose() { udp.Close(); }

    // Everything below one place in the device's tree: the rest of each address, and its value.
    // A text value is a byte[], a number is a long.
    public List<KeyValuePair<string, object>> Walk(string root)
    {
        var found = new List<KeyValuePair<string, object>>();
        var last = Array.ConvertAll(root.Split('.'), long.Parse);
        for (int guard = 0; guard < 20000; guard++)
        {
            var rows = Ask(25, false, last);
            if (rows.Count == 0) return found;
            foreach (var row in rows)
            {
                if (!row.Key.StartsWith(root + ".", StringComparison.Ordinal) || row.Value == null) return found;
                var next = Array.ConvertAll(row.Key.Split('.'), long.Parse);
                if (Compare(next, last) <= 0) throw new Exception("The device repeated itself.");
                last = next;
                found.Add(new KeyValuePair<string, object>(row.Key.Substring(root.Length + 1), row.Value));
            }
        }
        throw new Exception("The list was too long.");
    }

    static int Compare(long[] a, long[] b)
    {
        for (int i = 0; i < Math.Min(a.Length, b.Length); i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
        return a.Length.CompareTo(b.Length);
    }

    static byte[] Key(string password, byte[] engineId)
    {
        // RFC 3414, appendix A.2
        var p = Encoding.UTF8.GetBytes(password);
        var big = new byte[1048576];
        for (int i = 0; i < big.Length; i++) big[i] = p[i % p.Length];
        using (var sha = SHA1.Create())
        {
            var ku = sha.ComputeHash(big);
            return sha.ComputeHash(Join(ku, engineId, ku));
        }
    }

    List<KeyValuePair<string, object>> Ask(int repeat, bool hello, long[] from)
    {
        for (int attempt = 0; ; attempt++)
        {
            int request = ++id;
            var name = hello ? new byte[0] : Tlv(0x30, Join(Tlv(6, OidBody(from)), new byte[] { 5, 0 }));
            var pdu = Tlv(0xA5, Join(Int(request), Int(0), Int(hello ? 0 : repeat), Tlv(0x30, name)));
            if (hello) pdu[0] = 0xA0;
            var scoped = Tlv(0x30, Join(Tlv(4, engine), Tlv(4, new byte[0]), pdu));
            int now = time + (int)(DateTime.UtcNow - clock).TotalSeconds;
            var salt = new byte[8];
            byte[] data = scoped;
            if (!hello)
            {
                Random.GetBytes(salt);
                data = Tlv(4, Cfb(scoped, now, boots, salt, true));
            }
            var security = Tlv(0x30, Join(Tlv(4, engine), Int(boots), Int(now), Tlv(4, hello ? new byte[0] : user),
                Tlv(4, new byte[hello ? 0 : 12]), Tlv(4, hello ? new byte[0] : salt)));
            var header = Tlv(0x30, Join(Int(request), Int(65507), Tlv(4, new byte[] { (byte)(hello ? 4 : 7) }), Int(3)));
            var message = Tlv(0x30, Join(Int(3), header, Tlv(4, security), data));
            if (!hello)
            {
                // The signature goes where the 12 zeros are: just before the salt (2 + 8 bytes) at the end of the security part
                int at = message.Length - data.Length - 10 - 12;
                Array.Copy(Sign(message), 0, message, at, 12);
            }
            udp.Send(message, message.Length);
            try
            {
                while (true)
                {
                    IPEndPoint sender = null;
                    bool retry;
                    var rows = Read(udp.Receive(ref sender), request, hello, out retry);
                    if (retry) { if (attempt >= 3) throw new Exception("The device's clock did not match."); break; }
                    if (rows != null) return rows;
                }
            }
            catch (SocketException)
            {
                if (attempt >= 2) throw new Exception("No answer. Check the address, that SNMPv3 is on, and that nothing blocks UDP port 161.");
            }
        }
    }

    List<KeyValuePair<string, object>> Read(byte[] m, int request, bool hello, out bool retry)
    {
        retry = false;
        var all = new Reader(m, 0, m.Length).Open(0x30);
        if (all.Number() != 3) return null;
        var head = all.Open(0x30);
        if (head.Number() != request) return null;     // an answer to an older question
        head.Number();
        int flags = head.Bytes(4)[0];
        var sec = all.Open(4).Open(0x30);
        var hisEngine = sec.Bytes(4);
        int hisBoots = (int)sec.Number(), hisTime = (int)sec.Number();
        sec.Bytes(4);
        int signatureAt = sec.Next(4);
        var signature = sec.Bytes(4);
        var salt = sec.Bytes(4);
        if (hello) { engine = hisEngine; boots = hisBoots; time = hisTime; clock = DateTime.UtcNow; return new List<KeyValuePair<string, object>>(); }

        bool signed = (flags & 1) == 1;
        if (signed)
        {
            if (signature.Length != 12) throw new Exception("The answer was not signed correctly.");
            var copy = (byte[])m.Clone();
            Array.Clear(copy, signatureAt, 12);
            var right = Sign(copy);
            int wrong = 0;
            for (int i = 0; i < 12; i++) wrong |= right[i] ^ signature[i];
            if (wrong != 0) throw new Exception("The answer was not signed correctly.");
        }
        Reader scoped;
        if ((flags & 2) == 2)
        {
            if (salt.Length != 8) throw new Exception("The answer could not be read.");
            var plain = Cfb(all.Bytes(4), hisTime, hisBoots, salt, false);
            scoped = new Reader(plain, 0, plain.Length).Open(0x30);
        }
        else scoped = all.Open(0x30);
        scoped.Bytes(4); scoped.Bytes(4);

        int kind = scoped.Peek();
        var pdu = scoped.Open(kind);
        pdu.Number();
        long error = pdu.Number(); pdu.Number();
        var list = pdu.Open(0x30);
        var rows = new List<KeyValuePair<string, object>>();
        while (list.More)
        {
            var pair = list.Open(0x30);
            string name = OidText(pair.Bytes(6));
            int type = pair.Peek();
            var value = pair.Bytes(type);
            object v = value;
            if (type == 2 || type == 0x41 || type == 0x42 || type == 0x43 || type == 0x46) { long n = type == 2 && value.Length > 0 && value[0] > 127 ? -1 : 0; foreach (var b in value) n = (n << 8) | b; v = n; }
            else if (type >= 0x80) v = null;           // "nothing there" or "end of the list"
            rows.Add(new KeyValuePair<string, object>(name, v));
        }
        if (kind == 0xA8)
        {
            string why = rows.Count > 0 ? rows[0].Key : "";
            if (why.StartsWith("1.3.6.1.6.3.15.1.1.2")) { if (!signed) throw new Exception("The device's clock answer was not signed."); boots = hisBoots; time = hisTime; clock = DateTime.UtcNow; retry = true; return null; }
            if (why.StartsWith("1.3.6.1.6.3.15.1.1.3")) throw new Exception("The device does not know this SNMP user name.");
            if (why.StartsWith("1.3.6.1.6.3.15.1.1.5")) throw new Exception("The device refused the SNMP password.");
            throw new Exception("The device refused the question (" + why + ").");
        }
        if (!signed || (flags & 2) != 2) throw new Exception("The answer was not encrypted.");
        if (error != 0) throw new Exception("The device answered with SNMP error " + error + ".");
        return rows;
    }

    byte[] Sign(byte[] message) { using (var h = new HMACSHA1(authKey)) return h.ComputeHash(message); }

    // AES-128 in the CFB mode of RFC 3826
    byte[] Cfb(byte[] data, int t, int b, byte[] salt, bool encrypt)
    {
        var block = Join(Big(b), Big(t), salt);
        var result = new byte[data.Length];
        using (var aes = Aes.Create())
        {
            aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.None; aes.Key = privKey;
            using (var e = aes.CreateEncryptor())
                for (int i = 0; i < data.Length; i += 16)
                {
                    var pad = e.TransformFinalBlock(block, 0, 16);
                    block = new byte[16];
                    for (int j = 0; j < 16 && i + j < data.Length; j++)
                    {
                        result[i + j] = (byte)(data[i + j] ^ pad[j]);
                        block[j] = encrypt ? result[i + j] : data[i + j];
                    }
                }
        }
        return result;
    }

    static byte[] Big(int n) { return new[] { (byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n }; }
    static byte[] Join(params byte[][] parts) { var s = new MemoryStream(); foreach (var p in parts) s.Write(p, 0, p.Length); return s.ToArray(); }
    static byte[] Tlv(int tag, byte[] body)
    {
        byte[] size = body.Length < 128 ? new[] { (byte)body.Length } : body.Length < 256 ? new byte[] { 0x81, (byte)body.Length } : new byte[] { 0x82, (byte)(body.Length >> 8), (byte)body.Length };
        return Join(new[] { (byte)tag }, size, body);
    }
    static byte[] Int(int n)
    {
        var b = Big(n); int i = 0;
        while (i < 3 && b[i] == 0 && b[i + 1] < 128) i++;
        var r = new byte[4 - i]; Array.Copy(b, i, r, 0, r.Length);
        return Tlv(2, r);
    }
    static byte[] OidBody(long[] p)
    {
        var s = new MemoryStream(); s.WriteByte((byte)(p[0] * 40 + p[1]));
        for (int i = 2; i < p.Length; i++)
        {
            var stack = new Stack<byte>(); long n = p[i]; stack.Push((byte)(n & 127));
            while ((n >>= 7) > 0) stack.Push((byte)(n & 127 | 128));
            foreach (var b in stack) s.WriteByte(b);
        }
        return s.ToArray();
    }
    static string OidText(byte[] b)
    {
        if (b.Length == 0) return "";
        var s = new StringBuilder((b[0] / 40) + "." + (b[0] % 40)); long n = 0;
        for (int i = 1; i < b.Length; i++) { n = (n << 7) | (uint)(b[i] & 127); if (b[i] < 128) { s.Append('.').Append(n); n = 0; } }
        return s.ToString();
    }

    sealed class Reader
    {
        readonly byte[] d; int at; readonly int end;
        public Reader(byte[] data, int start, int stop) { d = data; at = start; end = stop; }
        public bool More { get { return at < end; } }
        public int Peek() { if (at >= end) throw new Exception("The answer was cut off."); return d[at]; }
        public int Next(int tag)
        {
            // Where the content of the next item starts, without moving there
            int keep = at, size; int start = Enter(tag, out size); at = keep; return start;
        }
        int Enter(int tag, out int size)
        {
            if (Peek() != tag || at + 2 > end) throw new Exception("The answer has an unexpected form.");
            int i = at + 1; size = d[i++];
            if (size > 127) { int k = size & 127; if (k > 3 || i + k > end) throw new Exception("The answer has an unexpected form."); size = 0; while (k-- > 0) size = size << 8 | d[i++]; }
            if (i + size > end) throw new Exception("The answer was cut off.");
            return i;
        }
        public Reader Open(int tag) { int size, i = Enter(tag, out size); at = i + size; return new Reader(d, i, at); }
        public byte[] Bytes(int tag) { int size, i = Enter(tag, out size); at = i + size; var r = new byte[size]; Array.Copy(d, i, r, 0, size); return r; }
        public long Number() { long n = 0; foreach (var b in Bytes(2)) n = n << 8 | b; return n; }
    }
}
