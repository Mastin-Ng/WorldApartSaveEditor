using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

namespace WorldApartSaveEditor
{
    // =========================================================================
    // 1. SimpleSave A1SV 加密与签名封装 (AES-256-CBC + HMAC-SHA256)
    // =========================================================================
    public static class SimpleSaveCrypto
    {
        private static readonly byte[] Magic = new byte[] { 0x41, 0x31, 0x53, 0x56 }; // "A1SV"
        private const byte FormatVersion = 1;
        private const byte KeyId = 1;
        private const int HeaderSize = 22; // 4 magic + 1 ver + 1 keyId + 16 IV
        private const int MacSize = 32;
        private const int MinEncryptedSize = 70;

        // 从 global-metadata.dat & GameAssembly.dll 提取的精确密钥
        private static readonly byte[] EncryptionKey = HexToBytes("eb972713304f73f1d06ff79304dc0048939a957250689a6937de9d1b60c77b9b");
        private static readonly byte[] AuthenticationKey = HexToBytes("67d92255f828454fb0176fc3262c47d56c77b070af57ae9f06b374ca883e10bd");

        private static byte[] HexToBytes(string hex)
        {
            byte[] bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
                bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return bytes;
        }

        public static bool IsEncrypted(byte[] data)
        {
            if (data == null || data.Length < 4) return false;
            return data[0] == Magic[0] && data[1] == Magic[1] && data[2] == Magic[2] && data[3] == Magic[3];
        }

        public static byte[] DecryptOrPassThrough(byte[] data, out bool wasEncrypted)
        {
            if (!IsEncrypted(data))
            {
                wasEncrypted = false;
                return data;
            }
            wasEncrypted = true;
            if (data.Length < MinEncryptedSize)
                throw new InvalidDataException("存档文件长度不足，可能已损坏。");
            if (data[4] != FormatVersion || data[5] != KeyId)
                throw new InvalidDataException(string.Format("不支持的加密存档版本 (ver={0}, keyId={1})。", data[4], data[5]));

            int cipherLen = data.Length - HeaderSize - MacSize;
            if (cipherLen <= 0 || (cipherLen % 16) != 0)
                throw new InvalidDataException("存档密文块长度无效。");

            using (var hmac = new HMACSHA256(AuthenticationKey))
            {
                byte[] computedMac = hmac.ComputeHash(data, 0, data.Length - MacSize);
                int macOffset = data.Length - MacSize;
                int diff = 0;
                for (int i = 0; i < MacSize; i++)
                    diff |= (computedMac[i] ^ data[macOffset + i]);
                if (diff != 0)
                    throw new InvalidDataException("存档完整性校验 (HMAC-SHA256) 失败！");
            }

            byte[] iv = new byte[16];
            Buffer.BlockCopy(data, 6, iv, 0, 16);

            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = EncryptionKey;
                aes.IV = iv;
                using (var decryptor = aes.CreateDecryptor())
                {
                    return decryptor.TransformFinalBlock(data, HeaderSize, cipherLen);
                }
            }
        }

        public static byte[] Encrypt(byte[] plaintext)
        {
            byte[] iv = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(iv);
            }

            byte[] ciphertext;
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = EncryptionKey;
                aes.IV = iv;
                using (var encryptor = aes.CreateEncryptor())
                {
                    ciphertext = encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
                }
            }

            byte[] output = new byte[HeaderSize + ciphertext.Length + MacSize];
            Buffer.BlockCopy(Magic, 0, output, 0, 4);
            output[4] = FormatVersion;
            output[5] = KeyId;
            Buffer.BlockCopy(iv, 0, output, 6, 16);
            Buffer.BlockCopy(ciphertext, 0, output, HeaderSize, ciphertext.Length);

            using (var hmac = new HMACSHA256(AuthenticationKey))
            {
                byte[] mac = hmac.ComputeHash(output, 0, HeaderSize + ciphertext.Length);
                Buffer.BlockCopy(mac, 0, output, HeaderSize + ciphertext.Length, MacSize);
            }

            return output;
        }
    }

    // =========================================================================
    // 2. 字节级无损保留的 MessagePack AST (Byte-Preserving MsgPack DOM)
    // =========================================================================
    public enum MsgPackKind
    {
        Nil,
        Bool,
        Int,
        UInt,
        Float,
        Double,
        String,
        Bin,
        Ext,
        Array,
        Map
    }

    public class MsgPackNode
    {
        public MsgPackKind Kind;
        public byte[] SourceBuffer;
        public int RawOffset;
        public int RawLength;
        public bool IsModified;
        public MsgPackNode Parent;

        public bool BoolVal;
        public long IntVal;
        public ulong UIntVal;
        public double FloatVal;
        public string StrVal;
        public byte[] BytesVal;
        public sbyte ExtType;
        public List<MsgPackNode> ArrayItems;
        public List<KeyValuePair<MsgPackNode, MsgPackNode>> MapEntries;

        public void MarkModified()
        {
            var cur = this;
            while (cur != null)
            {
                cur.IsModified = true;
                cur = cur.Parent;
            }
        }

        public static MsgPackNode CreateString(string s)
        {
            return new MsgPackNode { Kind = MsgPackKind.String, StrVal = s ?? "", IsModified = true };
        }

        public static MsgPackNode CreateInt(long v)
        {
            return new MsgPackNode { Kind = MsgPackKind.Int, IntVal = v, IsModified = true };
        }

        public static MsgPackNode CreateFloat(float f)
        {
            return new MsgPackNode { Kind = MsgPackKind.Float, FloatVal = f, IsModified = true };
        }

        public double AsDouble(double defaultVal = 0)
        {
            if (Kind == MsgPackKind.Float || Kind == MsgPackKind.Double) return FloatVal;
            if (Kind == MsgPackKind.Int) return IntVal;
            if (Kind == MsgPackKind.UInt) return UIntVal;
            return defaultVal;
        }

        // 用整数键查 Map（游戏里属性表的键是数字）
        public MsgPackNode GetMapValueByInt(long key)
        {
            if (Kind != MsgPackKind.Map || MapEntries == null) return null;
            for (int i = 0; i < MapEntries.Count; i++)
            {
                var k = MapEntries[i].Key;
                if ((k.Kind == MsgPackKind.Int || k.Kind == MsgPackKind.UInt) && k.AsInt64(long.MinValue) == key)
                    return MapEntries[i].Value;
            }
            return null;
        }

        public static MsgPackNode CreateBool(bool b)
        {
            return new MsgPackNode { Kind = MsgPackKind.Bool, BoolVal = b, IsModified = true };
        }

        public static MsgPackNode CreateArray(List<MsgPackNode> items = null)
        {
            var node = new MsgPackNode
            {
                Kind = MsgPackKind.Array,
                ArrayItems = items ?? new List<MsgPackNode>(),
                IsModified = true
            };
            foreach (var item in node.ArrayItems)
                item.Parent = node;
            return node;
        }

        public static MsgPackNode CreateMap()
        {
            return new MsgPackNode
            {
                Kind = MsgPackKind.Map,
                MapEntries = new List<KeyValuePair<MsgPackNode, MsgPackNode>>(),
                IsModified = true
            };
        }

        public string AsString()
        {
            if (Kind == MsgPackKind.String) return StrVal;
            if (Kind == MsgPackKind.Int) return IntVal.ToString();
            if (Kind == MsgPackKind.UInt) return UIntVal.ToString();
            return null;
        }

        public long AsInt64(long defaultVal = 0)
        {
            if (Kind == MsgPackKind.Int) return IntVal;
            if (Kind == MsgPackKind.UInt) return (long)UIntVal;
            return defaultVal;
        }

        public int AsInt32(int defaultVal = 0)
        {
            return (int)AsInt64(defaultVal);
        }

        public bool AsBool(bool defaultVal = false)
        {
            if (Kind == MsgPackKind.Bool) return BoolVal;
            return defaultVal;
        }

        public MsgPackNode GetMapValue(string key)
        {
            if (Kind != MsgPackKind.Map || MapEntries == null) return null;
            for (int i = 0; i < MapEntries.Count; i++)
            {
                var k = MapEntries[i].Key;
                if (k.Kind == MsgPackKind.String && k.StrVal == key)
                    return MapEntries[i].Value;
            }
            return null;
        }

        public void SetMapValue(string key, MsgPackNode val)
        {
            if (Kind != MsgPackKind.Map)
                throw new InvalidOperationException("Not a Map node.");
            val.Parent = this;
            for (int i = 0; i < MapEntries.Count; i++)
            {
                var k = MapEntries[i].Key;
                if (k.Kind == MsgPackKind.String && k.StrVal == key)
                {
                    MapEntries[i] = new KeyValuePair<MsgPackNode, MsgPackNode>(k, val);
                    MarkModified();
                    return;
                }
            }
            var keyNode = CreateString(key);
            keyNode.Parent = this;
            MapEntries.Add(new KeyValuePair<MsgPackNode, MsgPackNode>(keyNode, val));
            MarkModified();
        }

        public void SetIntValue(long v)
        {
            Kind = MsgPackKind.Int;
            IntVal = v;
            MarkModified();
        }

        public void SetBoolValue(bool b)
        {
            Kind = MsgPackKind.Bool;
            BoolVal = b;
            MarkModified();
        }

        public static MsgPackNode Parse(byte[] buffer)
        {
            int pos = 0;
            return ParseInternal(buffer, ref pos, null);
        }

        private static MsgPackNode ParseInternal(byte[] buf, ref int pos, MsgPackNode parent)
        {
            int start = pos;
            byte b = buf[pos++];
            var node = new MsgPackNode { SourceBuffer = buf, RawOffset = start, Parent = parent };

            if (b <= 0x7f)
            {
                node.Kind = MsgPackKind.Int;
                node.IntVal = b;
            }
            else if (b >= 0xe0)
            {
                node.Kind = MsgPackKind.Int;
                node.IntVal = unchecked((sbyte)b);
            }
            else if (b >= 0x80 && b <= 0x8f)
            {
                ReadMapBody(buf, ref pos, node, b & 0x0f);
            }
            else if (b >= 0x90 && b <= 0x9f)
            {
                ReadArrayBody(buf, ref pos, node, b & 0x0f);
            }
            else if (b >= 0xa0 && b <= 0xbf)
            {
                ReadStrBody(buf, ref pos, node, b & 0x1f);
            }
            else
            {
                switch (b)
                {
                    case 0xc0:
                        node.Kind = MsgPackKind.Nil;
                        break;
                    case 0xc2:
                        node.Kind = MsgPackKind.Bool;
                        node.BoolVal = false;
                        break;
                    case 0xc3:
                        node.Kind = MsgPackKind.Bool;
                        node.BoolVal = true;
                        break;
                    case 0xc4:
                        ReadBinBody(buf, ref pos, node, buf[pos++]);
                        break;
                    case 0xc5:
                        ReadBinBody(buf, ref pos, node, ReadUInt16BE(buf, ref pos));
                        break;
                    case 0xc6:
                        ReadBinBody(buf, ref pos, node, (int)ReadUInt32BE(buf, ref pos));
                        break;
                    case 0xc7:
                        {
                            int len = buf[pos++];
                            node.ExtType = unchecked((sbyte)buf[pos++]);
                            ReadExtBody(buf, ref pos, node, len);
                            break;
                        }
                    case 0xc8:
                        {
                            int len = ReadUInt16BE(buf, ref pos);
                            node.ExtType = unchecked((sbyte)buf[pos++]);
                            ReadExtBody(buf, ref pos, node, len);
                            break;
                        }
                    case 0xc9:
                        {
                            int len = (int)ReadUInt32BE(buf, ref pos);
                            node.ExtType = unchecked((sbyte)buf[pos++]);
                            ReadExtBody(buf, ref pos, node, len);
                            break;
                        }
                    case 0xca:
                        {
                            node.Kind = MsgPackKind.Float;
                            byte[] tmp = new byte[4];
                            tmp[3] = buf[pos++]; tmp[2] = buf[pos++]; tmp[1] = buf[pos++]; tmp[0] = buf[pos++];
                            node.FloatVal = BitConverter.ToSingle(tmp, 0);
                            break;
                        }
                    case 0xcb:
                        {
                            node.Kind = MsgPackKind.Double;
                            byte[] tmp = new byte[8];
                            for (int i = 7; i >= 0; i--) tmp[i] = buf[pos++];
                            node.FloatVal = BitConverter.ToDouble(tmp, 0);
                            break;
                        }
                    case 0xcc:
                        node.Kind = MsgPackKind.Int;
                        node.IntVal = buf[pos++];
                        break;
                    case 0xcd:
                        node.Kind = MsgPackKind.Int;
                        node.IntVal = ReadUInt16BE(buf, ref pos);
                        break;
                    case 0xce:
                        node.Kind = MsgPackKind.Int;
                        node.IntVal = ReadUInt32BE(buf, ref pos);
                        break;
                    case 0xcf:
                        node.Kind = MsgPackKind.UInt;
                        node.UIntVal = ReadUInt64BE(buf, ref pos);
                        node.IntVal = unchecked((long)node.UIntVal);
                        break;
                    case 0xd0:
                        node.Kind = MsgPackKind.Int;
                        node.IntVal = unchecked((sbyte)buf[pos++]);
                        break;
                    case 0xd1:
                        node.Kind = MsgPackKind.Int;
                        node.IntVal = unchecked((short)ReadUInt16BE(buf, ref pos));
                        break;
                    case 0xd2:
                        node.Kind = MsgPackKind.Int;
                        node.IntVal = unchecked((int)ReadUInt32BE(buf, ref pos));
                        break;
                    case 0xd3:
                        node.Kind = MsgPackKind.Int;
                        node.IntVal = unchecked((long)ReadUInt64BE(buf, ref pos));
                        break;
                    case 0xd4:
                        node.ExtType = unchecked((sbyte)buf[pos++]);
                        ReadExtBody(buf, ref pos, node, 1);
                        break;
                    case 0xd5:
                        node.ExtType = unchecked((sbyte)buf[pos++]);
                        ReadExtBody(buf, ref pos, node, 2);
                        break;
                    case 0xd6:
                        node.ExtType = unchecked((sbyte)buf[pos++]);
                        ReadExtBody(buf, ref pos, node, 4);
                        break;
                    case 0xd7:
                        node.ExtType = unchecked((sbyte)buf[pos++]);
                        ReadExtBody(buf, ref pos, node, 8);
                        break;
                    case 0xd8:
                        node.ExtType = unchecked((sbyte)buf[pos++]);
                        ReadExtBody(buf, ref pos, node, 16);
                        break;
                    case 0xd9:
                        ReadStrBody(buf, ref pos, node, buf[pos++]);
                        break;
                    case 0xda:
                        ReadStrBody(buf, ref pos, node, ReadUInt16BE(buf, ref pos));
                        break;
                    case 0xdb:
                        ReadStrBody(buf, ref pos, node, (int)ReadUInt32BE(buf, ref pos));
                        break;
                    case 0xdc:
                        ReadArrayBody(buf, ref pos, node, ReadUInt16BE(buf, ref pos));
                        break;
                    case 0xdd:
                        ReadArrayBody(buf, ref pos, node, (int)ReadUInt32BE(buf, ref pos));
                        break;
                    case 0xde:
                        ReadMapBody(buf, ref pos, node, ReadUInt16BE(buf, ref pos));
                        break;
                    case 0xdf:
                        ReadMapBody(buf, ref pos, node, (int)ReadUInt32BE(buf, ref pos));
                        break;
                    default:
                        throw new InvalidDataException(string.Format("未知的 MessagePack 标记 0x{0:X2} (位置 {1})", b, start));
                }
            }

            node.RawLength = pos - start;
            return node;
        }

        private static ushort ReadUInt16BE(byte[] buf, ref int pos)
        {
            ushort v = (ushort)((buf[pos] << 8) | buf[pos + 1]);
            pos += 2;
            return v;
        }

        private static uint ReadUInt32BE(byte[] buf, ref int pos)
        {
            uint v = ((uint)buf[pos] << 24) | ((uint)buf[pos + 1] << 16) | ((uint)buf[pos + 2] << 8) | buf[pos + 3];
            pos += 4;
            return v;
        }

        private static ulong ReadUInt64BE(byte[] buf, ref int pos)
        {
            ulong hi = ReadUInt32BE(buf, ref pos);
            ulong lo = ReadUInt32BE(buf, ref pos);
            return (hi << 32) | lo;
        }

        private static void ReadStrBody(byte[] buf, ref int pos, MsgPackNode node, int len)
        {
            node.Kind = MsgPackKind.String;
            node.StrVal = len > 0 ? Encoding.UTF8.GetString(buf, pos, len) : "";
            pos += len;
        }

        private static void ReadBinBody(byte[] buf, ref int pos, MsgPackNode node, int len)
        {
            node.Kind = MsgPackKind.Bin;
            pos += len;
        }

        private static void ReadExtBody(byte[] buf, ref int pos, MsgPackNode node, int len)
        {
            node.Kind = MsgPackKind.Ext;
            pos += len;
        }

        private static void ReadArrayBody(byte[] buf, ref int pos, MsgPackNode node, int count)
        {
            node.Kind = MsgPackKind.Array;
            node.ArrayItems = new List<MsgPackNode>(count);
            for (int i = 0; i < count; i++)
            {
                node.ArrayItems.Add(ParseInternal(buf, ref pos, node));
            }
        }

        private static void ReadMapBody(byte[] buf, ref int pos, MsgPackNode node, int count)
        {
            node.Kind = MsgPackKind.Map;
            node.MapEntries = new List<KeyValuePair<MsgPackNode, MsgPackNode>>(count);
            for (int i = 0; i < count; i++)
            {
                var k = ParseInternal(buf, ref pos, node);
                var v = ParseInternal(buf, ref pos, node);
                node.MapEntries.Add(new KeyValuePair<MsgPackNode, MsgPackNode>(k, v));
            }
        }

        public byte[] ToBytes()
        {
            using (var ms = new MemoryStream(RawLength > 0 ? RawLength + 1024 : 4096))
            {
                WriteTo(ms);
                return ms.ToArray();
            }
        }

        public void WriteTo(Stream s)
        {
            if (!IsModified && SourceBuffer != null && RawLength > 0)
            {
                s.Write(SourceBuffer, RawOffset, RawLength);
                return;
            }

            switch (Kind)
            {
                case MsgPackKind.Nil:
                    s.WriteByte(0xc0);
                    break;
                case MsgPackKind.Bool:
                    s.WriteByte(BoolVal ? (byte)0xc3 : (byte)0xc2);
                    break;
                case MsgPackKind.Int:
                    WriteInt64(s, IntVal);
                    break;
                case MsgPackKind.UInt:
                    WriteUInt64(s, UIntVal);
                    break;
                case MsgPackKind.String:
                    WriteString(s, StrVal ?? "");
                    break;
                case MsgPackKind.Float:
                    {
                        byte[] fb = BitConverter.GetBytes((float)FloatVal);
                        s.WriteByte(0xca);
                        s.WriteByte(fb[3]); s.WriteByte(fb[2]); s.WriteByte(fb[1]); s.WriteByte(fb[0]);
                        break;
                    }
                case MsgPackKind.Double:
                    {
                        byte[] db = BitConverter.GetBytes(FloatVal);
                        s.WriteByte(0xcb);
                        for (int i = 7; i >= 0; i--) s.WriteByte(db[i]);
                        break;
                    }
                case MsgPackKind.Array:
                    {
                        int n = ArrayItems != null ? ArrayItems.Count : 0;
                        if (n <= 15)
                        {
                            s.WriteByte((byte)(0x90 | n));
                        }
                        else if (n <= 65535)
                        {
                            s.WriteByte(0xdc);
                            WriteUInt16BE(s, (ushort)n);
                        }
                        else
                        {
                            s.WriteByte(0xdd);
                            WriteUInt32BE(s, (uint)n);
                        }
                        for (int i = 0; i < n; i++)
                            ArrayItems[i].WriteTo(s);
                        break;
                    }
                case MsgPackKind.Map:
                    {
                        int n = MapEntries != null ? MapEntries.Count : 0;
                        if (n <= 15)
                        {
                            s.WriteByte((byte)(0x80 | n));
                        }
                        else if (n <= 65535)
                        {
                            s.WriteByte(0xde);
                            WriteUInt16BE(s, (ushort)n);
                        }
                        else
                        {
                            s.WriteByte(0xdf);
                            WriteUInt32BE(s, (uint)n);
                        }
                        for (int i = 0; i < n; i++)
                        {
                            MapEntries[i].Key.WriteTo(s);
                            MapEntries[i].Value.WriteTo(s);
                        }
                        break;
                    }
                default:
                    if (SourceBuffer != null && RawLength > 0)
                        s.Write(SourceBuffer, RawOffset, RawLength);
                    break;
            }
        }

        private static void WriteUInt16BE(Stream s, ushort v)
        {
            s.WriteByte((byte)(v >> 8));
            s.WriteByte((byte)(v & 0xff));
        }

        private static void WriteUInt32BE(Stream s, uint v)
        {
            s.WriteByte((byte)(v >> 24));
            s.WriteByte((byte)((v >> 16) & 0xff));
            s.WriteByte((byte)((v >> 8) & 0xff));
            s.WriteByte((byte)(v & 0xff));
        }

        private static void WriteInt64(Stream s, long v)
        {
            if (v >= 0)
            {
                WriteUInt64(s, (ulong)v);
            }
            else if (v >= -32)
            {
                s.WriteByte(unchecked((byte)(sbyte)v));
            }
            else if (v >= sbyte.MinValue)
            {
                s.WriteByte(0xd0);
                s.WriteByte(unchecked((byte)(sbyte)v));
            }
            else if (v >= short.MinValue)
            {
                s.WriteByte(0xd1);
                WriteUInt16BE(s, unchecked((ushort)(short)v));
            }
            else if (v >= int.MinValue)
            {
                s.WriteByte(0xd2);
                WriteUInt32BE(s, unchecked((uint)(int)v));
            }
            else
            {
                s.WriteByte(0xd3);
                ulong uv = unchecked((ulong)v);
                WriteUInt32BE(s, (uint)(uv >> 32));
                WriteUInt32BE(s, (uint)(uv & 0xffffffffUL));
            }
        }

        private static void WriteUInt64(Stream s, ulong v)
        {
            if (v <= 0x7f)
            {
                s.WriteByte((byte)v);
            }
            else if (v <= byte.MaxValue)
            {
                s.WriteByte(0xcc);
                s.WriteByte((byte)v);
            }
            else if (v <= ushort.MaxValue)
            {
                s.WriteByte(0xcd);
                WriteUInt16BE(s, (ushort)v);
            }
            else if (v <= uint.MaxValue)
            {
                s.WriteByte(0xce);
                WriteUInt32BE(s, (uint)v);
            }
            else
            {
                s.WriteByte(0xcf);
                WriteUInt32BE(s, (uint)(v >> 32));
                WriteUInt32BE(s, (uint)(v & 0xffffffffUL));
            }
        }

        private static void WriteString(Stream s, string str)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(str);
            int len = bytes.Length;
            if (len <= 31)
            {
                s.WriteByte((byte)(0xa0 | len));
            }
            else if (len <= 255)
            {
                s.WriteByte(0xd9);
                s.WriteByte((byte)len);
            }
            else if (len <= 65535)
            {
                s.WriteByte(0xda);
                WriteUInt16BE(s, (ushort)len);
            }
            else
            {
                s.WriteByte(0xdb);
                WriteUInt32BE(s, (uint)len);
            }
            if (len > 0)
                s.Write(bytes, 0, len);
        }
    }

    // =========================================================================
    // 3. 静态配置数据模型 (从内嵌资源加载)
    // =========================================================================
    public class TalentInfo
    {
        public int Id;
        public string Name;
        public int Quality;
        public int Category;
        public int RealmId;
        public bool PreviewOnly;
        public string Desc;
        public int WorldCap;   // 随机生成时全世界最多几名 NPC 有（tbnpctalent.max_npc_count，0 = 不限）；不是同道叠加上限
        public int PoolId;     // 随机天赋池 1/2/3（tbnpctalentrandompool），0 = 不在随机池，只有固定槽位才有

        public string PoolText { get { return PoolId > 0 ? PoolId + " 号池" : "固定天赋"; } }

        public string QualityText
        {
            get
            {
                switch (Quality)
                {
                    case 5: return "仙品·红";
                    case 4: return "极品·金";
                    case 3: return "上品·紫";
                    case 2: return "良品·蓝";
                    default: return "凡品·绿";
                }
            }
        }

        public string CategoryText
        {
            get
            {
                switch (Category)
                {
                    case 1: return "战斗";
                    case 2: return "修炼";
                    case 3: return "游历/采集";
                    case 4: return "丹器/经商";
                    case 5: return "社交/同道";
                    case 6: return "性格/固有";
                    default: return "其他";
                }
            }
        }

        public string DisplayText
        {
            get
            {
                string p = PreviewOnly ? " [占位未实装]" : "";
                return string.Format("[{0} | {1}] {2} ({3}){4} — {5}", QualityText, CategoryText, Name, Id, p, Desc);
            }
        }

        public override string ToString()
        {
            return DisplayText;
        }
    }

    public class NpcSlotConfigInfo
    {
        public int SlotId;
        public int InitType;
        public int FixedTalentId;
        public int PoolId;
        public int RequiredRealmId;
    }

    public class NpcConfigInfo
    {
        public int Id;
        public string Name;
        public string Title;
        public bool CanBeDaoCompanion;
        public List<NpcSlotConfigInfo> Slots = new List<NpcSlotConfigInfo>();
        public string SheetSlotsSummary;
        public string SheetUnlockCond;
    }

    public class DaoPathNodeInfo
    {
        public int Id;
        public string PathName;
        public string Name;
        public int Cost;
        public string Desc;
    }

    public class ItemInfo
    {
        public int Id;
        public string Name;
        public int ItemType;
        public string TypeName;
        public string BagName;
        public int Quality;
        public long MaxPerGrid;
        public int Addable; // 0 = 不可添加, 1 = 已验证, 2 = 未验证, 3 = 任务物品（需确认）
        public string Desc;
        public int Format;  // 存档格式：0 普通 / 2 法宝(未炼制) / 3 丹药 / 4 璞石(未鉴定) / 5 功法心法
        public string Params;
        public int Realm;   // 境界（tbitem.cultivateRealm；0 = 没有）
        public int Tier;    // 阶数（丹方 / 药材 / 功法自己的阶数；其余 = 境界；0 = 没有）

        // 虚拟物品、货币、任务物品谈不上几阶
        private bool NoTier { get { return ItemType == 4 || ItemType == 5 || ItemType == 7; } }
        public string TierText { get { return Tier > 0 && !NoTier ? Tier + "阶" : "—"; } }
        public string RealmText
        {
            get
            {
                RealmInfo r;
                return Realm > 0 && !NoTier && MiscDatabase.Realms.TryGetValue(Realm, out r) ? r.Name.TrimEnd('期') : "—";
            }
        }

        public string StatusText
        {
            get
            {
                switch (Addable)
                {
                    case 1: return "可添加";
                    case 2: return "⚠未验证";
                    case 3: return "任务物品";
                    default: return "不可添加";
                }
            }
        }

        public string QualityText
        {
            get
            {
                switch (Quality)
                {
                    case 5: return "红";
                    case 4: return "金";
                    case 3: return "紫";
                    case 2: return "蓝";
                    case 1: return "绿";
                    default: return "—";
                }
            }
        }
    }

    public class AffixInfo
    {
        public int Id;
        public int PoolId;
        public string Realm;
        public int Quality;      // 0白 1绿 2蓝 3紫 4橙
        public int AttrId;
        public string DescTemplate;
        public double Min;
        public double Max;
        public bool Disabled;    // 游戏标注"待程序支持后启用"

        public static readonly string[] QualityNames = { "白", "绿", "蓝", "紫", "橙" };

        public string QualityText { get { return Quality >= 0 && Quality < QualityNames.Length ? QualityNames[Quality] : "?"; } }

        public override string ToString()
        {
            return string.Format("[{0}·{1}] {2}  ({3}~{4}){5}", Realm, QualityText, DescTemplate.Replace("{0}", ""), Min, Max, Disabled ? "  ⚠未实装" : "");
        }
    }

    public static class GameDatabase
    {
        public static Dictionary<int, AffixInfo> Affixes = new Dictionary<int, AffixInfo>();
        public static List<AffixInfo> AffixList = new List<AffixInfo>();
        public static Dictionary<int, string> AttrNames = new Dictionary<int, string>();
        public static Dictionary<int, ItemInfo> Items = new Dictionary<int, ItemInfo>();
        public static List<ItemInfo> ItemList = new List<ItemInfo>();
        public static Dictionary<int, TalentInfo> Talents = new Dictionary<int, TalentInfo>();
        public static List<TalentInfo> TalentList = new List<TalentInfo>();
        public static Dictionary<int, NpcConfigInfo> Npcs = new Dictionary<int, NpcConfigInfo>();
        public static List<NpcConfigInfo> NpcList = new List<NpcConfigInfo>();
        public static Dictionary<int, DaoPathNodeInfo> DaoNodes = new Dictionary<int, DaoPathNodeInfo>();

        public static void LoadEmbedded()
        {
            var asm = Assembly.GetExecutingAssembly();
            LoadTalents(ReadResourceLines(asm, "talent_db.tsv"));
            LoadNpcs(ReadResourceLines(asm, "npc_db.tsv"));
            LoadDaoNodes(ReadResourceLines(asm, "daopath_db.tsv"));
            LoadItems(ReadResourceLines(asm, "item_db.tsv"));
            LoadAffixes(ReadResourceLines(asm, "affix_db.tsv"));
            MiscDatabase.Load(ReadResourceLines(asm, "misc_db.tsv"));
            PillDatabase.Load(ReadResourceLines(asm, "pill_db.tsv"));
            AttrNames.Clear();
            foreach (var line in ReadResourceLines(asm, "attr_db.tsv"))
            {
                var p = line.Split('\t');
                if (p.Length >= 2) AttrNames[int.Parse(p[0])] = p[1];
            }
        }

        public static string AttrName(int id)
        {
            string n;
            return AttrNames.TryGetValue(id, out n) ? n : ("属性" + id);
        }

        private static void LoadAffixes(string[] lines)
        {
            Affixes.Clear();
            AffixList.Clear();
            var ci = System.Globalization.CultureInfo.InvariantCulture;
            foreach (var line in lines)
            {
                var p = line.Split('\t');
                if (p.Length < 9) continue;
                var a = new AffixInfo
                {
                    Id = int.Parse(p[0]),
                    PoolId = int.Parse(p[1]),
                    Realm = p[2],
                    Quality = int.Parse(p[3]),
                    AttrId = int.Parse(p[4]),
                    DescTemplate = p[5],
                    Min = double.Parse(p[6], ci),
                    Max = double.Parse(p[7], ci),
                    Disabled = p[8] == "1"
                };
                Affixes[a.Id] = a;
                AffixList.Add(a);
            }
            AffixList = AffixList.OrderBy(x => x.PoolId).ThenBy(x => x.AttrId).ThenBy(x => x.Quality).ToList();
        }

        private static void LoadItems(string[] lines)
        {
            Items.Clear();
            ItemList.Clear();
            var tagRx = new System.Text.RegularExpressions.Regex("<[^>]+>");
            foreach (var line in lines)
            {
                var p = line.Split('\t');
                if (p.Length < 9) continue;
                var it = new ItemInfo
                {
                    Id = int.Parse(p[0]),
                    Name = p[1],
                    ItemType = int.Parse(p[2]),
                    TypeName = p[3],
                    BagName = p[4],
                    Quality = int.Parse(p[5]),
                    MaxPerGrid = Math.Max(1, long.Parse(p[6])),
                    Addable = int.Parse(p[7]),
                    Desc = tagRx.Replace(p[8], ""),
                    Format = p.Length > 9 && p[9].Length > 0 ? int.Parse(p[9]) : 0,
                    Params = p.Length > 10 ? p[10] : "",
                    Realm = p.Length > 11 ? int.Parse(p[11]) : 0,
                    Tier = p.Length > 12 ? int.Parse(p[12]) : 0
                };
                Items[it.Id] = it;
                ItemList.Add(it);
            }
        }

        private static string[] ReadResourceLines(Assembly asm, string resName)
        {
            using (var s = asm.GetManifestResourceStream(resName))
            {
                if (s == null) return new string[0];
                using (var sr = new StreamReader(s, Encoding.UTF8))
                {
                    return sr.ReadToEnd().Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                }
            }
        }

        private static void LoadTalents(string[] lines)
        {
            Talents.Clear();
            TalentList.Clear();
            foreach (var line in lines)
            {
                var p = line.Split('\t');
                if (p.Length < 7) continue;
                var t = new TalentInfo
                {
                    Id = int.Parse(p[0]),
                    Name = p[1],
                    Quality = int.Parse(p[2]),
                    Category = int.Parse(p[3]),
                    RealmId = int.Parse(p[4]),
                    PreviewOnly = p[5] == "1",
                    Desc = p[6],
                    WorldCap = p.Length > 7 ? int.Parse(p[7]) : 0,
                    PoolId = p.Length > 8 ? int.Parse(p[8]) : 0
                };
                Talents[t.Id] = t;
                TalentList.Add(t);
            }
        }

        private static void LoadNpcs(string[] lines)
        {
            Npcs.Clear();
            NpcList.Clear();
            foreach (var line in lines)
            {
                var p = line.Split('\t');
                if (p.Length < 5) continue;
                var npc = new NpcConfigInfo
                {
                    Id = int.Parse(p[0]),
                    Name = p[1],
                    Title = p[2],
                    CanBeDaoCompanion = p[3] == "1",
                    SheetSlotsSummary = p.Length > 5 ? p[5] : "",
                    SheetUnlockCond = p.Length > 6 ? p[6] : ""
                };
                if (!string.IsNullOrEmpty(p[4]))
                {
                    foreach (var sp in p[4].Split(','))
                    {
                        var kv = sp.Split(':');
                        if (kv.Length >= 5)
                        {
                            npc.Slots.Add(new NpcSlotConfigInfo
                            {
                                SlotId = int.Parse(kv[0]),
                                InitType = int.Parse(kv[1]),
                                FixedTalentId = int.Parse(kv[2]),
                                PoolId = int.Parse(kv[3]),
                                RequiredRealmId = int.Parse(kv[4])
                            });
                        }
                    }
                }
                Npcs[npc.Id] = npc;
                NpcList.Add(npc);
            }
        }

        private static void LoadDaoNodes(string[] lines)
        {
            DaoNodes.Clear();
            foreach (var line in lines)
            {
                var p = line.Split('\t');
                if (p.Length < 5) continue;
                var nd = new DaoPathNodeInfo
                {
                    Id = int.Parse(p[0]),
                    PathName = p[1],
                    Name = p[2],
                    Cost = int.Parse(p[3]),
                    Desc = p[4]
                };
                DaoNodes[nd.Id] = nd;
            }
        }
    }

    // =========================================================================
    // 4. 持续锁定的修改项模型 (支持游戏运行中自动合并并覆盖最新运行存档)
    // =========================================================================
    // =========================================================================
    // 额外配置数据（misc_db.tsv）
    // =========================================================================
    public class LayerInfo
    {
        public int Id; public string Name; public long NpcExp; public int Realm;
        public long PlayerExp;   // 主角这一层要的修为（tbcultivatelayer.next_level_exp）
        public int VersionRequired;   // 游戏开放到这一层需要的境界版本（tbcultivatelayer.version_required）
        public bool IsOpen { get { return MiscDatabase.RealmVersion <= 0 || VersionRequired <= MiscDatabase.RealmVersion; } }
        public override string ToString() { return IsOpen ? Name : Name + "（本版本未开放）"; }
    }
    public class RealmInfo { public int Id; public string Name; public int AllyCapacity; }
    public class AvatarInfo { public int Id; public string Name; public int Category; public string Unlock; }   // 头像（tbavatarresource）
    public class BondVideoInfo { public int NpcId; public int VideoId; public string Title; public string Extra; public int InitSpaceId; }   // 专属结缘动画
    public class SupportSkillInfo { public int Id; public string Name; public int Tier; public int Element; public int NpcId; public string Desc; }
    public class ResonanceInfo { public int Id; public string Name; public int NpcId; public int UnlockLayer; public string Desc; }
    public class PillLevelInfo { public int Level; public long Exp; public string Title; public int RequiredLayer; public override string ToString() { return string.Format("{0} 级 · {1}", Level, Title); } }
    public class FurnaceInfo { public int Id; public string Name; public int ItemId; public override string ToString() { return Id + " · " + Name; } }
    public class ProtoTier { public int Tier; public long ScoreMin; public List<KeyValuePair<int, double>> Attrs = new List<KeyValuePair<int, double>>(); }
    public class PassiveInfo { public int Id; public string Name; public int Tier; public List<int> InitSkills = new List<int>(); public int SlotCount; public int BookItemId; }
    public class SkillInfo { public int Id; public string Name; public int AbilityKind; public int Tier; public int BookItemId; }
    public class ForgeLevelInfo { public int Level; public string Title; public long Exp; public int PointReward; public List<int> Unlocks = new List<int>(); public override string ToString() { return string.Format("{0} 级 · {1}", Level, Title); } }
    // 本命法宝（tbsignatureartifact）：两项温养成长（属性、上限、计数用的统计项）
    public class SigArtifactInfo
    {
        public int Id; public string Name; public int G1Attr; public long G1Cap; public int G1Metric; public int G2Attr; public long G2Cap; public int G2Metric; public string NurtureName; public string G1Desc; public string G2Desc;
        // 每项分两段：结丹段 Stage1Count 次加到 Stage1Bonus；元婴期起累计到 TotalCount 次补到上限（TotalCount 是累计总数）
        public long G1Stage1Count, G1TotalCount, G1Stage1Bonus, G2Stage1Count, G2TotalCount, G2Stage1Bonus;
    }

    // 本命法宝温养加成：照搬游戏 SignatureArtifactNurture.Calculate / SignatureArtifactNurtureAwards.Through（反汇编核对，
    // 和游戏界面 8 个数值逐个对上）。每段的次数平分成三档，越往后每次加得越多，余数在最后几次补齐。
    //   结丹期以下：没有加成；结丹期：只算结丹段，上限 = 结丹段加成；元婴期起：再算第二段（累计次数超过结丹段的部分），上限 = 总上限
    public static class SigNurture
    {
        public const int CoreRealm = 3, NascentRealm = 4;

        // 一段：actions 次分完 budget 点，已经做了 n 次时加了多少
        public static long Through(long actions, long budget, long n)
        {
            if (actions <= 0 || budget < actions || n <= 0) return 0;
            if (n >= actions) return budget;
            long s1 = (actions + 2) / 3, s2 = (actions + 1) / 3, s3 = actions - s1 - s2;   // 三档的次数
            long w = s1 + 2 * s2 + 3 * s3, extra = budget - actions;
            long w1 = extra / w + 1, w2 = 2 * extra / w + 1, w3 = 3 * extra / w + 1;     // 三档每次加多少
            long rest = budget - w3 * s3 - w2 * s2 - w1 * s1;                          // 余数，最后几次补
            long n1 = Math.Min(n, s1), n2 = Math.Min(Math.Max(n - s1, 0), s2), n3 = Math.Max(n - s1 - s2, 0);
            return w1 * n1 + w2 * n2 + w3 * n3 + Math.Max(n - actions + rest, 0);
        }

        // 一项温养在某个境界、累计 count 次时加了多少，shownCap = 游戏界面上的「/ 上限」
        public static long Bonus(long stage1Count, long totalCount, long stage1Budget, long cap, long count, int realm, out long shownCap)
        {
            bool nascent = realm >= NascentRealm;
            shownCap = nascent ? cap : stage1Budget;
            if (realm < CoreRealm || count <= 0 || totalCount <= stage1Count || cap <= stage1Budget) return 0;
            long v = Through(stage1Count, stage1Budget, count);
            if (nascent && count > stage1Count) v += Through(totalCount - stage1Count, cap - stage1Budget, count - stage1Count);
            return Math.Min(v, int.MaxValue);
        }
    }
    // 本命法宝祭炼条目（tbsignatureartifactrefine）
    public class SigRefineInfo { public int Id; public int ArtifactId; public string Name; public string Effect; public string Condition; public int RequiredRealm; }
    // 灵宠（tbpetbase）：灵宠本身是一个 NPC，用信物结契；等阶 0 灵窍 → 3 化形
    public class PetInfo { public int NpcId; public string Name; public int Quality; public int Species; public int Element; public int InitialRank; public int ContractItemId; public long ContractItemCount; public int InitialActiveSkill; public string Location; public int NeedPlayerRealm; }
    // 灵宠等阶（tbpetstage）：突破到这一阶要的培养材料、突破材料，这一阶的主动灵技和二选一的被动灵技
    public class PetStageInfo { public int NpcId; public int Rank; public int Material; public long MaterialCount; public int BreakMaterial; public long BreakCount; public int ActiveSkill; public int PassiveA; public int PassiveB; }
    public class ForgeTalentInfo { public int Id; public string Name; public string Desc; public int ReqLevel; public int Cost; public override string ToString() { return string.Format("{0}（{1}级，{2}点）— {3}", Name, ReqLevel, Cost, Desc); } }

    public static class MiscDatabase
    {
        public static List<LayerInfo> Layers = new List<LayerInfo>();
        public static Dictionary<int, RealmInfo> Realms = new Dictionary<int, RealmInfo>();
        public static Dictionary<int, string> Towns = new Dictionary<int, string>();
        public static Dictionary<int, string> Sects = new Dictionary<int, string>();
        public static List<PillLevelInfo> PillLevels = new List<PillLevelInfo>();
        public static List<FurnaceInfo> Furnaces = new List<FurnaceInfo>();
        public static Dictionary<int, List<ProtoTier>> Protos = new Dictionary<int, List<ProtoTier>>();
        public static Dictionary<int, PassiveInfo> Passives = new Dictionary<int, PassiveInfo>();
        public static Dictionary<int, SkillInfo> Skills = new Dictionary<int, SkillInfo>();
        public static List<ForgeLevelInfo> ForgeLevels = new List<ForgeLevelInfo>();
        public static List<ForgeTalentInfo> ForgeTalents = new List<ForgeTalentInfo>();
        public static Dictionary<int, string> ArtifactTiers = new Dictionary<int, string>();   // 炼器品阶名（tbalchemyscoretier）
        public static Dictionary<int, SigArtifactInfo> SigArtifacts = new Dictionary<int, SigArtifactInfo>();
        public static HashSet<int> SigAdventureQuests = new HashSet<int>();   // 问道天衡「完成不同的奇遇」算的任务
        public static Dictionary<int, SigRefineInfo> SigRefines = new Dictionary<int, SigRefineInfo>();
        public static int RealmVersion;   // 当前游戏版本开放到的境界版本（tbconstants.version.CURRENT_GAME_REALM_VERSION）
        public static List<PetInfo> Pets = new List<PetInfo>();
        public static List<SupportSkillInfo> SupportSkills = new List<SupportSkillInfo>();   // 辅助功法（同道共鸣技能）
        public static List<AvatarInfo> Avatars = new List<AvatarInfo>();
        public static List<BondVideoInfo> BondVideos = new List<BondVideoInfo>();   // 有专属结缘动画的女角色（tbnpcrelationinteractionrule）
        public static BondVideoInfo BondVideoOf(int npcId) { return BondVideos.FirstOrDefault(x => x.NpcId == npcId); }
        public static HashSet<int> BedroomNpcs = new HashSet<int>();                          // 能入住小重天的角色（tbnpcbedroom）
        public static Dictionary<int, int> HouseRoomCounts = new Dictionary<int, int>();     // 仙居楼等级 → 房间数（tbhomebuilding）
        public static Dictionary<int, string> SpacePaths = new Dictionary<int, string>();   // 场景 id → 「河望镇 › 客栈大堂」（tbspace 沿 fatherSpace 拼）
        public static string SpacePath(long id) { string v; return SpacePaths.TryGetValue((int)id, out v) ? v : null; }
        public static List<ResonanceInfo> Resonances = new List<ResonanceInfo>();            // 共鸣加成（筑基 / 结丹）
        public static Dictionary<int, int> SoulCapNodes = new Dictionary<int, int>();        // 道途节点 → 魂幡容量（基础或追加）
        public static Dictionary<int, List<PetStageInfo>> PetStages = new Dictionary<int, List<PetStageInfo>>();
        public static Dictionary<int, KeyValuePair<string, string>> PetSkills = new Dictionary<int, KeyValuePair<string, string>>();   // 灵技 id → (名字, 说明)
        public static Dictionary<int, string> PetRankNames = new Dictionary<int, string>();
        public static Dictionary<int, string> PetQualityNames = new Dictionary<int, string>();
        public static Dictionary<int, string> PetSpeciesNames = new Dictionary<int, string>();
        public static string PetRankName(int r) { string n; return PetRankNames.TryGetValue(r, out n) ? n : ("第" + r + "阶"); }
        public static string PetSkillName(int id) { KeyValuePair<string, string> v; return PetSkills.TryGetValue(id, out v) ? v.Key : (id == 0 ? "" : id.ToString()); }
        // 游戏表里的数值是 [3.63636363636%] 这种：去掉方括号，长小数四舍五入到两位
        private static readonly System.Text.RegularExpressions.Regex LongDecimal = new System.Text.RegularExpressions.Regex(@"\d+\.\d{3,}");
        public static string PetSkillDesc(int id)
        {
            KeyValuePair<string, string> v;
            if (!PetSkills.TryGetValue(id, out v)) return "";
            string s = v.Value.Replace("[", "").Replace("]", "").Replace("\\n", " ");
            return LongDecimal.Replace(s, m => Math.Round(double.Parse(m.Value, System.Globalization.CultureInfo.InvariantCulture), 2).ToString("0.##", System.Globalization.CultureInfo.InvariantCulture));
        }

        public static void Load(string[] lines)
        {
            var ci = System.Globalization.CultureInfo.InvariantCulture;
            foreach (var line in lines)
            {
                var p = line.Split('\t');
                if (p.Length < 3) continue;
                int id;
                if (!int.TryParse(p[1], out id)) continue;
                switch (p[0])
                {
                    case "layer": Layers.Add(new LayerInfo { Id = id, Name = p[2], NpcExp = p.Length > 3 ? long.Parse(p[3]) : 0, Realm = p.Length > 4 ? int.Parse(p[4]) : 0, VersionRequired = p.Length > 5 ? int.Parse(p[5]) : 0, PlayerExp = p.Length > 6 ? long.Parse(p[6]) : 0 }); break;
                    case "bondvid": BondVideos.Add(new BondVideoInfo { NpcId = id, VideoId = int.Parse(p[2]), Title = p.Length > 3 ? p[3] : "", Extra = p.Length > 4 ? p[4] : "", InitSpaceId = p.Length > 5 ? int.Parse(p[5]) : 0 }); break;
                    case "bedroom": BedroomNpcs.Add(id); break;
                    case "houselv": HouseRoomCounts[id] = int.Parse(p[2]); break;
                    case "spacepath": SpacePaths[id] = p[2]; break;
                    case "avatar": Avatars.Add(new AvatarInfo { Id = id, Name = p[2], Category = p.Length > 3 ? int.Parse(p[3]) : 0, Unlock = p.Length > 4 ? p[4] : "" }); break;
                    case "support": if (p.Length > 6) SupportSkills.Add(new SupportSkillInfo { Id = id, Name = p[2], Tier = int.Parse(p[3]), Element = int.Parse(p[4]), NpcId = int.Parse(p[5]), Desc = p[6].Replace("\\n", " ") }); break;
                    case "resonance": if (p.Length > 5) Resonances.Add(new ResonanceInfo { Id = id, Name = p[2], NpcId = int.Parse(p[3]), UnlockLayer = int.Parse(p[4]), Desc = p[5] }); break;
                    case "soulcap": SoulCapNodes[id] = int.Parse(p[2]); break;
                    case "realmver": RealmVersion = id; break;
                    case "atier": ArtifactTiers[id] = p[2]; break;
                    case "pet":
                        if (p.Length < 12) break;
                        Pets.Add(new PetInfo
                        {
                            NpcId = id, Name = p[2], Quality = int.Parse(p[3]), Species = int.Parse(p[4]), Element = int.Parse(p[5]), InitialRank = int.Parse(p[6]),
                            ContractItemId = int.Parse(p[7]), ContractItemCount = long.Parse(p[8]), InitialActiveSkill = int.Parse(p[9]), Location = p[10], NeedPlayerRealm = int.Parse(p[11])
                        });
                        break;
                    case "petstage":
                        {
                            if (p.Length < 10) break;
                            var st = new PetStageInfo
                            {
                                NpcId = id, Rank = int.Parse(p[2]), Material = int.Parse(p[3]), MaterialCount = long.Parse(p[4]), BreakMaterial = int.Parse(p[5]), BreakCount = long.Parse(p[6]),
                                ActiveSkill = int.Parse(p[7]), PassiveA = int.Parse(p[8]), PassiveB = int.Parse(p[9])
                            };
                            List<PetStageInfo> lst;
                            if (!PetStages.TryGetValue(id, out lst)) PetStages[id] = lst = new List<PetStageInfo>();
                            lst.Add(st);
                        }
                        break;
                    case "petskill": PetSkills[id] = new KeyValuePair<string, string>(p[2], p.Length > 3 ? p[3] : ""); break;
                    case "petrank": PetRankNames[id] = p[2]; break;
                    case "petquality": PetQualityNames[id] = p[2]; break;
                    case "petspecies": PetSpeciesNames[id] = p[2]; break;
                    case "sigart":
                        SigArtifacts[id] = new SigArtifactInfo
                        {
                            Id = id, Name = p[2], G1Attr = int.Parse(p[3]), G1Cap = long.Parse(p[4]), G1Metric = int.Parse(p[5]),
                            G2Attr = int.Parse(p[6]), G2Cap = long.Parse(p[7]), G2Metric = int.Parse(p[8]),
                            NurtureName = p.Length > 9 ? p[9] : "", G1Desc = p.Length > 10 ? p[10] : "", G2Desc = p.Length > 11 ? p[11] : ""
                        };
                        if (p.Length > 17)
                        {
                            var sa = SigArtifacts[id];
                            sa.G1Stage1Count = long.Parse(p[12]); sa.G1TotalCount = long.Parse(p[13]); sa.G1Stage1Bonus = long.Parse(p[14]);
                            sa.G2Stage1Count = long.Parse(p[15]); sa.G2TotalCount = long.Parse(p[16]); sa.G2Stage1Bonus = long.Parse(p[17]);
                        }
                        break;
                    case "sigadv": SigAdventureQuests.Add(id); break;
                    case "sigrefine":
                        SigRefines[id] = new SigRefineInfo { Id = id, ArtifactId = int.Parse(p[2]), Name = p[3], Effect = p[4], Condition = p[5], RequiredRealm = p.Length > 6 ? int.Parse(p[6]) : 0 };
                        break;
                    case "realm": Realms[id] = new RealmInfo { Id = id, Name = p[2], AllyCapacity = p.Length > 3 ? int.Parse(p[3]) : 0 }; break;
                    case "town": Towns[id] = p[2]; break;
                    case "sect": Sects[id] = p[2]; break;
                    case "plevel": PillLevels.Add(new PillLevelInfo { Level = id, Exp = long.Parse(p[2]), Title = p[3], RequiredLayer = int.Parse(p[4]) }); break;
                    case "furnace": Furnaces.Add(new FurnaceInfo { Id = id, Name = p[2], ItemId = int.Parse(p[3]) }); break;
                    case "proto":
                        {
                            var tiers = new List<ProtoTier>();
                            foreach (var t in p[2].Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                            {
                                var f = t.Split(':');
                                var pt = new ProtoTier { Tier = int.Parse(f[0]), ScoreMin = long.Parse(f[1]) };
                                if (f.Length > 2)
                                    foreach (var a in f[2].Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                                    {
                                        var kv = a.Split('=');
                                        pt.Attrs.Add(new KeyValuePair<int, double>(int.Parse(kv[0]), double.Parse(kv[1], ci)));
                                    }
                                tiers.Add(pt);
                            }
                            Protos[id] = tiers;
                            break;
                        }
                    case "passive":
                        {
                            var pi = new PassiveInfo { Id = id, Name = p[2], Tier = int.Parse(p[3]), SlotCount = int.Parse(p[5]), BookItemId = int.Parse(p[6]) };
                            foreach (var s in p[4].Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)) pi.InitSkills.Add(int.Parse(s));
                            Passives[id] = pi;
                            break;
                        }
                    case "skill":
                        Skills[id] = new SkillInfo { Id = id, Name = p[2], AbilityKind = int.Parse(p[3]), Tier = int.Parse(p[4]), BookItemId = int.Parse(p[5]) };
                        break;
                    case "alevel":
                        {
                            var fl = new ForgeLevelInfo { Level = id, Title = p[2], Exp = long.Parse(p[3]), PointReward = int.Parse(p[4]) };
                            if (p.Length > 5) foreach (var s in p[5].Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)) fl.Unlocks.Add(int.Parse(s));
                            ForgeLevels.Add(fl);
                            break;
                        }
                    case "atalent":
                        ForgeTalents.Add(new ForgeTalentInfo { Id = id, Name = p[2], Desc = p[3], ReqLevel = int.Parse(p[4]), Cost = int.Parse(p[5]) });
                        break;
                }
            }
        }

        public static string LayerName(long id)
        {
            var l = Layers.FirstOrDefault(x => x.Id == id);
            return l != null ? l.Name : ("第" + id + "层");
        }
    }

    // =========================================================================
    // 炼丹数据（pill_db.tsv）
    // =========================================================================
    public class PillRecipeInfo { public int Id; public string Name; public int Tier; public int Element; public string Category; public bool Enabled; public int MaxUse; public int ItemId; public string Hint; public string Source; }
    public class PillEffectInfo
    {
        public int Id; public string Name; public int Tier; public int Element; public string Desc;
        public override string ToString() { return string.Format("{0}（{1}阶·{2}）— {3}", Name, Tier, PillDatabase.ElementName(Element), Desc); }
    }
    public class PillTalentLevel { public int Rank; public string Value; public int Cost; public int ReqLevel; }
    // 属性丹服用上限加成的来源（局外效果 炼丹["属性丹药使用上限增加"](N)；SourceType 4 = 道途节点）
    public class PillUseLimitBonus { public int EffectId; public int SourceType; public int SourceId; public int Value; public string Name; }
    // 奇遇副产物（有服用上限、加永久属性）：RecipeId > 0 按丹药记，= 0 按普通物品记
    public class SpecialPillEffect { public int Index; public int AttrId; public double Value; }
    public class SpecialPillInfo { public int ItemId; public string Name; public int RecipeId; public int Limit; public string Extra; public List<SpecialPillEffect> Effects = new List<SpecialPillEffect>(); }
    public class PillTalentInfo { public int Id; public string Name; public string Phase; public string Desc; public List<PillTalentLevel> Levels = new List<PillTalentLevel>(); }

    public static class PillDatabase
    {
        public static List<PillRecipeInfo> Recipes = new List<PillRecipeInfo>();
        public static List<PillEffectInfo> Effects = new List<PillEffectInfo>();
        public static List<PillTalentInfo> Talents = new List<PillTalentInfo>();
        public static List<PillUseLimitBonus> UseLimitBonuses = new List<PillUseLimitBonus>();
        public static List<SpecialPillInfo> Specials = new List<SpecialPillInfo>();
        public static Dictionary<int, int> ItemUseLimits = new Dictionary<int, int>();   // 不是丹方丹、但限次加永久属性的物品 → 上限
        public static SpecialPillInfo SpecialOf(int itemId) { return Specials.FirstOrDefault(x => x.ItemId == itemId); }
        // 丹药累计永久属性的总上限（ALCHEMY_PERM_ATTR_TOTAL_CAP，百分比属性要 /1000）
        public static Dictionary<int, long> PermTotalCaps = new Dictionary<int, long>();
        // 游戏按 实际服用上限 / 5 等比放大总上限（RefinePillOutGameEffectDomain.ScaleAttributePillTotalCap）
        public const int TotalCapScaleBase = 5;
        // 属性丹：丹方类别为「属性」且有服用上限；突破丹不吃道途加成
        public static bool IsAttributePill(PillRecipeInfo r) { return r != null && r.Category == "属性" && r.MaxUse > 0; }
        private static readonly string[] Elements = { "无", "金", "木", "水", "火", "土" };
        public static string ElementName(int e) { return e >= 0 && e < Elements.Length ? Elements[e] : "?"; }

        public static void Load(string[] lines)
        {
            foreach (var line in lines)
            {
                var p = line.Split('\t');
                if (p.Length < 3) continue;
                int id;
                if (!int.TryParse(p[1], out id)) continue;
                switch (p[0])
                {
                    case "recipe":
                        Recipes.Add(new PillRecipeInfo { Id = id, Name = p[2], Tier = int.Parse(p[3]), Element = int.Parse(p[4]), Category = p[5], Enabled = p[6] == "1", MaxUse = int.Parse(p[7]), ItemId = int.Parse(p[8]), Hint = p.Length > 9 ? p[9] : "", Source = p.Length > 10 ? p[10] : "" });
                        break;
                    case "effect":
                        Effects.Add(new PillEffectInfo { Id = id, Name = p[2], Tier = int.Parse(p[3]), Element = int.Parse(p[4]), Desc = p.Length > 5 ? p[5] : "" });
                        break;
                    case "uselimit":
                        UseLimitBonuses.Add(new PillUseLimitBonus { EffectId = id, SourceType = int.Parse(p[2]), SourceId = int.Parse(p[3]), Value = int.Parse(p[4]), Name = p.Length > 5 ? p[5] : "" });
                        break;
                    case "itemlimit":
                        ItemUseLimits[id] = int.Parse(p[2]);
                        break;
                    case "special":
                        {
                            var sp = new SpecialPillInfo { ItemId = id, Name = p[2], RecipeId = int.Parse(p[3]), Limit = int.Parse(p[4]), Extra = p.Length > 6 ? p[6] : "" };
                            foreach (var ef in p[5].Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                            {
                                var f = ef.Split(':');
                                sp.Effects.Add(new SpecialPillEffect { Index = int.Parse(f[0]), AttrId = int.Parse(f[1]), Value = double.Parse(f[2], System.Globalization.CultureInfo.InvariantCulture) });
                            }
                            Specials.Add(sp);
                            break;
                        }
                    case "permcap":
                        PermTotalCaps[id] = long.Parse(p[2]);
                        break;
                    case "ptalent":
                        {
                            var t = new PillTalentInfo { Id = id, Name = p[2], Phase = p[3], Desc = p[4] };
                            foreach (var lv in p[5].Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                            {
                                var f = lv.Split(':');
                                t.Levels.Add(new PillTalentLevel { Rank = int.Parse(f[0]), Value = f[1], Cost = int.Parse(f[2]), ReqLevel = int.Parse(f[3]) });
                            }
                            Talents.Add(t);
                            break;
                        }
                }
            }
        }
    }

    public class NpcSlotEditItem
    {
        public int SlotId;
        public int TalentId;
        public bool Unlocked;
    }

    public class NpcPendingEdit
    {
        public int NpcId;
        public int Intimacy;
        public List<NpcSlotEditItem> Slots = new List<NpcSlotEditItem>();
    }

    public class SaveSlotEntry
    {
        public string SlotFolder;
        public string GameWorldPath;
        public string MetaPath;
        public string SlotName;
        public string CharacterName = "未知角色";
        public string RealmText = "";
        public string GameTimeText = "";
        public string SaveTimeText = "";

        public override string ToString()
        {
            return string.Format("[{0}] {1} | {2} | {3} ({4})",
                SlotName, CharacterName,
                string.IsNullOrEmpty(RealmText) ? "未知境界" : RealmText,
                GameTimeText, SaveTimeText);
        }
    }

    // =========================================================================
    // 5. 主窗口 UI
    // =========================================================================
    public class MainForm : Form
    {
        private ComboBox cmbSlots;
        private Button btnRefreshSlots;
        private Button btnBrowseSlot;
        private Button btnBackupNow;
        private Button btnRestoreBackup;
        private Button btnTopSaveNow;
        private Button btnSaveChanges;
        private CheckBox chkAutoLockEdits;
        private bool warnedGameRunning = false;
        private Label lblStatus;
        private Timer liveWatchTimer;

        // 道途与角色属性页控件
        private Label lblPlayerSummary;
        private NumericUpDown numPathPoints;
        private ListBox lstLearnedNodes;
        private Button btnResetDaoPath;
        private NumericUpDown numSpiritPoints;
        private Button btnResetSpiritRoots;
        private Label lblSpiritSummary;
        private NumericUpDown numAlignment;
        private Label lblAlignmentInfo;
        private NumericUpDown numCharm;
        private Label lblCharmInfo;
        private NumericUpDown[] numExplore = new NumericUpDown[5];
        private Label[] lblExploreLv = new Label[5];
        private Label lblExploreInfo;
        private NumericUpDown numDemonQi;
        private Label lblDemonQiInfo;
        private CheckBox chkDemonQiForce;

        // 背包物品页控件
        private ListView lvBag;
        private NumericUpDown numBagCount;
        private Label lblBagSummary;
        private TextBox txtSearchItem;
        private ComboBox cmbItemBag;
        private CheckBox chkShowUnverified;
        private ListView lvAddItems;
        private Label lblItemDesc;
        private NumericUpDown numAddCount;
        private Label lblPillGrade;
        private ComboBox cmbPillGrade;

        // NPC 天赋修改页控件
        private TextBox txtSearchNpc;
        private CheckBox chkOnlyCompanion;
        private CheckBox chkOnlyInSave;
        private CheckBox chkOnlyDead;
        private ListView lvNpcs;

        private Label lblNpcTitle;
        private TextBox txtNpcSheetRef;
        private NumericUpDown numNpcIntimacy;

        private TextBox txtFilterTalent;
        private ComboBox cmbFilterQuality;
        // NPC 天赋槽数量：炼气/筑基/结丹/元婴/化神各开一个（结丹期版本起最多 5 个）
        private const int MaxTalentSlots = 5;
        private CheckBox[] chkSlotEnabled = new CheckBox[MaxTalentSlots];
        // 游戏配置里"固定天赋"的槽位（InitType = 0）不允许修改天赋
        private bool[] slotFixed = new bool[MaxTalentSlots];
        private int[] slotFixedTalentId = new int[MaxTalentSlots];
        private bool[] slotFixedInSave = new bool[MaxTalentSlots];   // 固定槽在存档里是否已经生成
        private ComboBox[] cmbSlotTalent = new ComboBox[MaxTalentSlots];
        private CheckBox[] chkSlotUnlocked = new CheckBox[MaxTalentSlots];
        private Label[] lblSlotDesc = new Label[MaxTalentSlots];
        private Button btnUnlockAllSlots;
        private Button btnRestoreDefaultSlots;
        private Button btnApplyNpc;

        // 当前加载的存档状态与持续锁定队列
        private SaveSlotEntry currentSlot;
        private bool currentWasEncrypted = true;
        private MsgPackNode rootNode;
        private Dictionary<int, MsgPackNode> saveNpcMap = new Dictionary<int, MsgPackNode>();
        // 只记录 NPC 天赋修改，用于"后台锁定"时重新套用；道途/灵根是一次性操作，绝不自动重复执行
        private Dictionary<int, NpcPendingEdit> lockedNpcEdits = new Dictionary<int, NpcPendingEdit>();

        private int selectedNpcId = -1;
        private List<TalentInfo> filteredTalents = new List<TalentInfo>();
        private DateTime lastKnownDiskWriteUtc = DateTime.MinValue;
        private bool isWritingDisk = false;

        public MainForm()
        {
            Text = "不问凡尘 · 存档修改器 v1.8.2";
            Size = new Size(1440, 900);
            MinimumSize = new Size(1280, 800);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Regular);

            BuildUI();
            ScanDefaultSaveSlots();

            liveWatchTimer = new Timer { Interval = 1800 };
            liveWatchTimer.Tick += OnLiveWatchTimerTick;
            liveWatchTimer.Tick += (s, e) => UpdateGameStateIndicator();
            liveWatchTimer.Start();
        }

        // =========================================================================
        // 界面：深色标题栏 + 工具栏 + 左侧分组导航 + 隐藏页签的主区域 + 底部状态栏
        // =========================================================================
        private static readonly Color ThemeInk = Color.FromArgb(30, 42, 56);
        private static readonly Color ThemeSide = Color.FromArgb(36, 52, 71);
        private static readonly Color ThemeSideHover = Color.FromArgb(48, 69, 94);
        private static readonly Color ThemeGold = Color.FromArgb(201, 160, 99);
        private static readonly Color ThemePage = Color.FromArgb(245, 246, 248);
        private static readonly Color ThemeGreen = Color.FromArgb(34, 125, 85);
        private static readonly Color ThemeBorder = Color.FromArgb(168, 178, 192);

        private Label lblHeaderSub;
        private Label lblGameVersion;
        private Label lblGameState;
        private readonly List<KeyValuePair<Button, TabPage>> navItems = new List<KeyValuePair<Button, TabPage>>();

        private void BuildUI()
        {
            BackColor = ThemePage;

            // ---------- 标题栏 ----------
            var pnlHeader = new Panel { Dock = DockStyle.Top, Height = 58, BackColor = ThemeInk };
            var lblTitle = new Label
            {
                Text = "不问凡尘 · 存档修改器",
                Location = new Point(18, 8), AutoSize = true, ForeColor = Color.White,
                Font = new Font("Microsoft YaHei UI", 15f, FontStyle.Bold)
            };
            var lblVer = new Label { Text = "v1.8.2", Location = new Point(236, 18), AutoSize = true, ForeColor = ThemeGold, Font = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold) };
            lblHeaderSub = new Label { Text = "尚未加载存档", Location = new Point(290, 12), AutoSize = true, ForeColor = Color.FromArgb(190, 200, 212), Font = new Font("Microsoft YaHei UI", 10f) };
            lblGameState = new Label
            {
                Text = "", AutoSize = false, Size = new Size(190, 26), TextAlign = ContentAlignment.MiddleCenter,
                Anchor = AnchorStyles.Top | AnchorStyles.Right, Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold)
            };
            DetectInstalledGameVersion();
            bool outdated = installedSteamBuild > 0 && installedSteamBuild != TargetSteamBuild;
            lblGameVersion = new Label { Text = VersionHeaderText(), Location = new Point(292, 36), AutoSize = true, ForeColor = outdated ? Color.FromArgb(255, 196, 120) : Color.FromArgb(150, 165, 182), Font = new Font("Microsoft YaHei UI", 8.5f, outdated ? FontStyle.Bold : FontStyle.Regular) };
            pnlHeader.Controls.AddRange(new Control[] { lblTitle, lblVer, lblHeaderSub, lblGameState, lblGameVersion });
            pnlHeader.Resize += (s, e) => lblGameState.Location = new Point(pnlHeader.Width - lblGameState.Width - 16, 16);

            // ---------- 工具栏 ----------
            var pnlTop = new Panel { Dock = DockStyle.Top, Height = 50, BackColor = Color.White, Padding = new Padding(12, 0, 12, 0) };
            pnlTop.Paint += (s, e) => e.Graphics.DrawLine(new Pen(ThemeBorder), 0, pnlTop.Height - 1, pnlTop.Width, pnlTop.Height - 1);
            var lblSlot = new Label { Text = "当前存档：", Location = new Point(14, 16), AutoSize = true, Font = new Font(Font, FontStyle.Bold), ForeColor = ThemeInk };
            cmbSlots = new ComboBox { Location = new Point(88, 12), Width = 470, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbSlots.SelectedIndexChanged += (s, e) => { if (!slotTextRefreshing) LoadSelectedSlot(false); };
            btnRefreshSlots = new Button { Text = "刷新存档列表", Location = new Point(568, 10), Size = new Size(108, 30) };
            btnRefreshSlots.Click += (s, e) => ScanDefaultSaveSlots();
            btnBrowseSlot = new Button { Text = "手动选档…", Location = new Point(682, 10), Size = new Size(90, 30) };
            btnBrowseSlot.Click += (s, e) => BrowseSaveFile();
            btnBackupNow = new Button { Text = "备份此档", Location = new Point(778, 10), Size = new Size(84, 30) };
            btnBackupNow.Click += (s, e) => ManualBackupCurrentSlot();
            btnRestoreBackup = new Button { Text = "还原备份…", Location = new Point(868, 10), Size = new Size(90, 30) };
            btnRestoreBackup.Click += (s, e) => RestoreFromBackup();
            btnUndo = new Button { Text = "撤销上一次修改", Location = new Point(964, 10), Size = new Size(150, 30), Enabled = false };
            btnUndo.Click += (s, e) => UndoLastChange();
            btnTopSaveNow = new Button
            {
                Text = "保存到选中存档", Size = new Size(150, 32), Anchor = AnchorStyles.Top | AnchorStyles.Right,
                BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font(Font, FontStyle.Bold)
            };
            btnTopSaveNow.Click += (s, e) => WriteCurrentSaveImmediately(true);
            pnlTop.Controls.AddRange(new Control[] { lblSlot, cmbSlots, btnRefreshSlots, btnBrowseSlot, btnBackupNow, btnRestoreBackup, btnUndo, btnTopSaveNow });
            pnlTop.Resize += (s, e) => btnTopSaveNow.Location = new Point(pnlTop.Width - btnTopSaveNow.Width - 14, 9);

            // 后台锁定开关放到【使用教程】页的高级设置里
            chkAutoLockEdits = new CheckBox
            {
                Text = "后台锁定 NPC 天赋：游戏开着时，若游戏重新写入了当前选中的存档，自动把已改的 NPC 天赋再写回去（不动道途/灵根/好感，也不碰其他存档）",
                AutoSize = true, Checked = false, ForeColor = Color.FromArgb(35, 70, 135)
            };

            // ---------- 底部状态栏 ----------
            var pnlBottom = new Panel { Dock = DockStyle.Bottom, Height = 46, Padding = new Padding(14, 6, 14, 6), BackColor = Color.White };
            pnlBottom.Paint += (s, e) => e.Graphics.DrawLine(new Pen(ThemeBorder), 0, 0, pnlBottom.Width, 0);
            btnSaveChanges = new Button
            {
                Text = "保存到选中存档（自动备份）", Dock = DockStyle.Right, Width = 240,
                BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font(Font.FontFamily, 10f, FontStyle.Bold)
            };
            btnSaveChanges.Click += (s, e) => WriteCurrentSaveImmediately(true);
            lblStatus = new Label { Text = "就绪。", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Font = new Font(Font, FontStyle.Bold), ForeColor = Color.FromArgb(25, 55, 105) };
            pnlBottom.Controls.Add(lblStatus);
            pnlBottom.Controls.Add(btnSaveChanges);

            // ---------- 主区域（隐藏页签头，用左侧导航切换） ----------
            var tabs = new TabControl { Dock = DockStyle.Fill, Appearance = TabAppearance.FlatButtons, ItemSize = new Size(0, 1), SizeMode = TabSizeMode.Fixed };
            mainTabs = tabs;
            var tabHelp = new TabPage("使用教程");
            var tabNpc = new TabPage("NPC 天赋"); npcTabPage = tabNpc;
            var tabComp = new TabPage("同道 / 道侣 / 洞府");
            var tabDao = new TabPage("道途 / 灵根 / 善恶 / 魅力 / 魔气");
            var tabAttr = new TabPage("属性 / 精力");
            var tabLearn = new TabPage("功法心法");
            var tabBag = new TabPage("背包物品");
            var tabArt = new TabPage("法宝词条");
            var tabSig = new TabPage("本命法宝");
            var tabPet = new TabPage("灵宠图鉴");
            var tabTalentDex = new TabPage("天赋图鉴");
            var tabAlchemy = new TabPage("炼丹 / 炼器");
            var tabRep = new TabPage("声望 / 货币 / 迷雾 / 难度");
            var tabCompare = new TabPage("存档对比");
            var tabDonate = new TabPage("支持作者");

            BuildNpcTab(tabNpc);
            BuildCompanionTab(tabComp);
            BuildDaoTab(tabDao);
            BuildAttrTab(tabAttr);
            BuildLearnTab(tabLearn);
            BuildBagTab(tabBag);
            BuildArtifactTab(tabArt);
            BuildSigTab(tabSig);
            BuildPetTab(tabPet);
            BuildTalentDexTab(tabTalentDex);
            BuildRepTab(tabRep);          // 要在炼丹页之前（炼丹/炼器分组从这里移过去）
            BuildAlchemyTab(tabAlchemy);
            BuildHelpTab(tabHelp);
            BuildCompareTab(tabCompare);
            BuildDonateTab(tabDonate);

            foreach (var tp in new[] { tabHelp, tabNpc, tabTalentDex, tabComp, tabDao, tabAttr, tabLearn, tabBag, tabArt, tabSig, tabPet, tabAlchemy, tabRep, tabCompare, tabDonate })
            {
                tp.BackColor = ThemePage;
                tp.Padding = new Padding(6);
                tabs.TabPages.Add(tp);
            }

            // ---------- 左侧导航 ----------
            var nav = new Panel { Dock = DockStyle.Left, Width = 196, BackColor = ThemeSide, Padding = new Padding(0, 8, 0, 8), AutoScroll = true };
            var groups = new List<KeyValuePair<string, KeyValuePair<string, TabPage>[]>>
            {
                new KeyValuePair<string, KeyValuePair<string, TabPage>[]>("开始", new[] { P("◆  使用教程", tabHelp), P("⇄  存档对比", tabCompare) }),
                new KeyValuePair<string, KeyValuePair<string, TabPage>[]>("人物", new[] { P("★  NPC 天赋", tabNpc), P("✧  天赋图鉴", tabTalentDex), P("♥  同道 / 道侣 / 洞府", tabComp) }),
                new KeyValuePair<string, KeyValuePair<string, TabPage>[]>("修炼", new[] { P("☯  道途 / 灵根 / 善恶", tabDao), P("▲  属性 / 精力", tabAttr), P("✎  功法心法", tabLearn) }),
                new KeyValuePair<string, KeyValuePair<string, TabPage>[]>("物品", new[] { P("▣  背包物品", tabBag), P("⚔  法宝词条", tabArt), P("✦  本命法宝", tabSig), P("❖  灵宠图鉴", tabPet) }),
                new KeyValuePair<string, KeyValuePair<string, TabPage>[]>("炼丹与经营", new[] { P("⚗  炼丹 / 炼器", tabAlchemy), P("⌂  声望 / 货币 / 难度", tabRep) }),
                new KeyValuePair<string, KeyValuePair<string, TabPage>[]>("其他", new[] { P("♡  支持作者", tabDonate) }),
            };
            int y = 8;
            var navControls = new List<Control>();
            foreach (var g in groups)
            {
                navControls.Add(new Label { Text = g.Key, Location = new Point(18, y), AutoSize = true, ForeColor = Color.FromArgb(130, 148, 170), Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Bold) });
                y += 20;
                foreach (var item in g.Value)
                {
                    var b = new Button
                    {
                        Text = item.Key, Location = new Point(8, y), Size = new Size(172, 33), TextAlign = ContentAlignment.MiddleLeft,
                        FlatStyle = FlatStyle.Flat, ForeColor = Color.FromArgb(214, 221, 230), BackColor = ThemeSide,
                        Font = new Font("Microsoft YaHei UI", 10f), Padding = new Padding(8, 0, 0, 0), Cursor = Cursors.Hand, Tag = "nav"
                    };
                    b.FlatAppearance.BorderSize = 0;
                    b.FlatAppearance.MouseOverBackColor = ThemeSideHover;
                    var page = item.Value;
                    b.Click += (s, e) => tabs.SelectedTab = page;
                    navItems.Add(new KeyValuePair<Button, TabPage>(b, page));
                    navControls.Add(b);
                    y += 35;
                }
                y += 6;
            }
            nav.Controls.AddRange(navControls.ToArray());
            tabs.SelectedIndexChanged += (s, e) => UpdateNavHighlight();

            Controls.Add(tabs);
            Controls.Add(nav);
            Controls.Add(pnlBottom);
            Controls.Add(pnlTop);
            Controls.Add(pnlHeader);

            ApplyTheme(this);
            UpdateNavHighlight();
            UpdateGameStateIndicator();
        }

        private static KeyValuePair<string, TabPage> P(string text, TabPage page) { return new KeyValuePair<string, TabPage>(text, page); }

        private void UpdateNavHighlight()
        {
            foreach (var kv in navItems)
            {
                bool on = mainTabs.SelectedTab == kv.Value;
                kv.Key.BackColor = on ? ThemeGold : ThemeSide;
                kv.Key.ForeColor = on ? ThemeInk : Color.FromArgb(214, 221, 230);
                kv.Key.Font = new Font("Microsoft YaHei UI", 10f, on ? FontStyle.Bold : FontStyle.Regular);
                kv.Key.FlatAppearance.MouseOverBackColor = on ? ThemeGold : ThemeSideHover;
            }
        }

        private void UpdateGameStateIndicator()
        {
            if (lblGameState == null) return;
            bool running = IsGameRunning();
            lblGameState.Text = running ? "● 游戏正在运行" : "● 游戏未运行";
            lblGameState.ForeColor = running ? Color.FromArgb(255, 196, 120) : Color.FromArgb(140, 220, 170);
            lblGameState.BackColor = running ? Color.FromArgb(70, 48, 30) : Color.FromArgb(28, 64, 50);
        }

        // 只刷新存档下拉框里当前项的文字（不重新读档）
        private bool slotTextRefreshing;
        private void RefreshCurrentSlotText()
        {
            int i = cmbSlots != null ? cmbSlots.SelectedIndex : -1;
            if (i < 0) return;
            slotTextRefreshing = true;
            try { cmbSlots.Items[i] = cmbSlots.Items[i]; cmbSlots.SelectedIndex = i; }
            finally { slotTextRefreshing = false; }
            UpdateHeaderInfo();
        }

        private void UpdateHeaderInfo()
        {
            if (lblHeaderSub == null) return;
            if (currentSlot == null) { lblHeaderSub.Text = "尚未加载存档"; return; }
            lblHeaderSub.Text = string.Format("{0}　·　{1}　·　{2}　·　存档 {3}",
                currentSlot.CharacterName, string.IsNullOrEmpty(currentSlot.RealmText) ? "未知境界" : currentSlot.RealmText,
                currentSlot.GameTimeText, currentSlot.SlotName);
        }

        // 去掉按钮/复选框里显示成方块的彩色表情（代理对字符和变体选择符）
        private static string StripColorEmoji(string s)
        {
            if (string.IsNullOrEmpty(s)) return s;
            var sb = new StringBuilder();
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { i++; continue; }
                if (c == '️' || c == '‍') continue;
                sb.Append(c);
            }
            return sb.ToString().Trim();
        }

        // 按钮统一样式：都有边框；悬停变色 + 边框变深，按下再深一点；禁用时变灰（不是一块发灰的绿色）
        private static readonly Color ThemeAccent = Color.FromArgb(52, 110, 180);
        private static readonly Color BtnHoverBack = Color.FromArgb(230, 239, 250);
        private static readonly Color BtnDownBack = Color.FromArgb(208, 225, 246);
        private static readonly Color BtnDisabledBack = Color.FromArgb(234, 236, 240);
        private static readonly Color BtnDisabledInk = Color.FromArgb(150, 158, 168);
        private static readonly Color BtnDisabledBorder = Color.FromArgb(206, 211, 218);
        private readonly Dictionary<Button, Color?> buttonFill = new Dictionary<Button, Color?>();

        private void StyleButton(Button b, Color? fill)
        {
            bool first = !buttonFill.ContainsKey(b);
            buttonFill[b] = fill;
            b.FlatStyle = FlatStyle.Flat;
            b.UseVisualStyleBackColor = false;
            b.Cursor = Cursors.Hand;
            b.FlatAppearance.BorderSize = 1;
            if (first)
            {
                b.MouseEnter += (s, e) => { if (b.Enabled) b.FlatAppearance.BorderColor = ButtonHoverBorder(b); };
                b.MouseLeave += (s, e) => PaintButtonState(b);
                b.EnabledChanged += (s, e) => PaintButtonState(b);
            }
            PaintButtonState(b);
        }

        private Color ButtonHoverBorder(Button b)
        {
            Color? fill; buttonFill.TryGetValue(b, out fill);
            return fill.HasValue ? ControlPaint.Dark(fill.Value, 0.25f) : ThemeAccent;
        }

        private void PaintButtonState(Button b)
        {
            Color? fill; buttonFill.TryGetValue(b, out fill);
            if (!b.Enabled)
            {
                b.BackColor = BtnDisabledBack; b.ForeColor = BtnDisabledInk;
                b.FlatAppearance.BorderColor = BtnDisabledBorder;
                b.FlatAppearance.MouseOverBackColor = BtnDisabledBack; b.FlatAppearance.MouseDownBackColor = BtnDisabledBack;
                b.Cursor = Cursors.Default;
                return;
            }
            b.Cursor = Cursors.Hand;
            if (fill.HasValue)
            {
                Color f = fill.Value;
                b.BackColor = f; b.ForeColor = Color.White;
                b.FlatAppearance.BorderColor = ControlPaint.Dark(f, 0.08f);
                b.FlatAppearance.MouseOverBackColor = ControlPaint.Light(f, 0.25f);
                b.FlatAppearance.MouseDownBackColor = ControlPaint.Dark(f, 0.05f);
            }
            else
            {
                b.BackColor = Color.White; b.ForeColor = ThemeInk;
                b.FlatAppearance.BorderColor = ThemeBorder;
                b.FlatAppearance.MouseOverBackColor = BtnHoverBack;
                b.FlatAppearance.MouseDownBackColor = BtnDownBack;
            }
        }

        private bool IsInsidePage(Control c)
        {
            for (var p = c.Parent; p != null; p = p.Parent) if (p is TabPage) return true;
            return false;
        }

        // 自动大小的说明文字：最宽只到父容器右边（留 8px），超出就换行；父容器变宽变窄时跟着调整
        private void WrapLabelToParent(Label lb)
        {
            Control parent = lb.Parent;
            Action fit = () =>
            {
                int w = parent.ClientSize.Width - lb.Left - 8;
                if (w > 40) lb.MaximumSize = new Size(w, 0);
            };
            fit();
            parent.Resize += (s, e) => fit();
        }

        private void ApplyTheme(Control root)
        {
            foreach (Control c in root.Controls)
            {
                var b = c as Button;
                if (b != null && !"nav".Equals(b.Tag))
                {
                    b.Text = StripColorEmoji(b.Text);
                    // 没单独设颜色的按钮会继承父容器的底色（白 / 浅灰），这种算普通按钮；自己设了颜色的才算彩色按钮
                    Color parentBack = b.Parent != null ? b.Parent.BackColor : SystemColors.Control;
                    bool colored = b.BackColor.ToArgb() != parentBack.ToArgb() && b.BackColor.ToArgb() != SystemColors.Control.ToArgb()
                                   && b.BackColor.ToArgb() != Color.White.ToArgb();
                    Color? fill = null;
                    if (colored) fill = (b.BackColor.G > b.BackColor.R && b.BackColor.G > b.BackColor.B) ? ThemeGreen : b.BackColor;
                    StyleButton(b, fill);
                }
                var lb = c as Label;
                if (lb != null && lb.AutoSize && lb.Parent != null && !(lb.Parent is ScrollableControl && ((ScrollableControl)lb.Parent).AutoScroll) && IsInsidePage(lb))
                    WrapLabelToParent(lb);
                var cb = c as CheckBox;
                if (cb != null) cb.Text = StripColorEmoji(cb.Text);
                var gb = c as GroupBox;
                if (gb != null) gb.Text = StripColorEmoji(gb.Text);
                var tp = c as TabPage;
                if (tp != null && tp.Parent != mainTabs) tp.BackColor = ThemePage;
                var lv = c as ListView;
                if (lv != null) lv.BorderStyle = BorderStyle.FixedSingle;
                if (c.HasChildren) ApplyTheme(c);
            }
        }

        // ---------- 使用教程页 ----------
        private void BuildHelpTab(TabPage tab)
        {
            var rtb = new RichTextBox
            {
                Dock = DockStyle.Fill, ReadOnly = true, BorderStyle = BorderStyle.None, BackColor = Color.White,
                Font = new Font("Microsoft YaHei UI", 10.5f), DetectUrls = false, ScrollBars = RichTextBoxScrollBars.Vertical
            };
            var adv = new Panel { Dock = DockStyle.Bottom, Height = 70, BackColor = Color.White, Padding = new Padding(16, 6, 16, 6) };
            var lblAdv = new Label { Text = "高级设置", Location = new Point(16, 8), AutoSize = true, Font = new Font(Font, FontStyle.Bold), ForeColor = ThemeInk };
            chkAutoLockEdits.Location = new Point(16, 34);
            adv.Controls.AddRange(new Control[] { lblAdv, chkAutoLockEdits });
            adv.Paint += (s, e) => e.Graphics.DrawLine(new Pen(ThemeBorder), 0, 0, adv.Width, 0);

            var wrap = new Panel { Dock = DockStyle.Fill, Padding = new Padding(24, 16, 24, 8), BackColor = Color.White };
            wrap.Controls.Add(rtb);
            tab.Controls.Add(wrap);
            tab.Controls.Add(adv);

            Action<string> H1 = t => { rtb.SelectionFont = new Font("Microsoft YaHei UI", 16f, FontStyle.Bold); rtb.SelectionColor = ThemeInk; rtb.AppendText(t + "\n"); };
            Action<string> H2 = t => { rtb.SelectionFont = new Font("Microsoft YaHei UI", 12.5f, FontStyle.Bold); rtb.SelectionColor = Color.FromArgb(150, 110, 50); rtb.AppendText("\n" + t + "\n"); };
            Action<string> Pa = t => { rtb.SelectionFont = new Font("Microsoft YaHei UI", 10.5f); rtb.SelectionColor = Color.FromArgb(50, 58, 70); rtb.AppendText(t + "\n"); };
            Action<string, string> Item = (k, v) =>
            {
                rtb.SelectionFont = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold); rtb.SelectionColor = ThemeInk; rtb.AppendText("  " + k + "　");
                rtb.SelectionFont = new Font("Microsoft YaHei UI", 10.5f); rtb.SelectionColor = Color.FromArgb(50, 58, 70); rtb.AppendText(v + "\n");
            };

            H1("使用教程");
            Pa("这个工具直接修改《不问凡尘》的本地存档文件，不会注入游戏。每次写入前都会自动备份，改坏了可以随时还原。");

            H2("适配版本");
            Item("游戏版本", string.Format("这个修改器按《不问凡尘》Steam Build {0}（{1} 更新）、存档格式 {2} 制作。", TargetSteamBuild, TargetGameDate, TargetSaveVersion));
            Item("游戏更新后", "右上角标题栏会显示\"游戏已更新\"。新版本里新增的物品、丹方等不会出现在列表里，个别功能也可能不准，改之前记得备份，并留意修改器的更新。");

            H2("一、三步上手");
            Item("① 关掉游戏", "最稳妥。游戏开着时，它下次自动存档可能会把你的修改覆盖掉。");
            Item("② 选一个存档", "在上方【当前存档】下拉框里选。推荐选手动存档（manual_xx），自动存档（auto）会被游戏轮流覆盖。");
            Item("③ 修改并写入", "在左侧选一个功能页修改。绝大多数按钮点一下就会立刻写入存档（并自动备份），不需要再另外点保存。");
            Item("④ 进游戏读档", "打开游戏，读取你刚才改的那个存档，就能看到效果。");

            H2("二、安全须知");
            Item("自动备份", "每次写入前，原存档会备份到【文档\\WorldApartSaveEditor_Backups】。第一次修改前的原档永久保留，另外保留最近 20 份。");
            Item("撤销上一次修改", "上方【撤销上一次修改】按钮会把当前存档退回到最近一次修改之前，可以连续点、一步步往回退（只记这次打开编辑器后的修改）。");
            Item("还原备份", "点上方【还原备份…】，选一个备份里的 gameworld.msgpack 即可恢复。");
            Item("只写一个存档", "工具只会写入上方选中的那一个存档，不会动其他存档。");
            Item("游戏开着时", "右上角会显示\"游戏正在运行\"。这时写入会先弹出提醒；写完要马上在游戏里读取这个存档。");

            H2("三、各功能页说明");
            Item("NPC 天赋", "修改 NPC 的天赋槽、好感（满好感 500）、境界和寿元；死去的 NPC 在列表里标红显示\"（已故）\"，可以一键复活并恢复生前关系（会同步修炼结算进度）。某个 NPC 吃不了丹药、开悟助道 / 传功点不了时，用「修炼结算」里的修复按钮，也可以一次检查修复全部卡住的 NPC。标\"固定天赋\"的槽位是游戏设定，不能更换；\"随机天赋\"可以自由改。");
            Item("天赋图鉴", "全部 NPC 天赋一览：品质、类别、在几号随机池（还是只有固定槽位才有）、效果全文；读了存档还会显示谁带着、你的同道身上生效了哪些、哪些天赋几名同道重复了。搜索框也能搜人名（输入名字看她身上的天赋）。「世界上限」是随机生成时全世界最多几名 NPC 会抽到，不是同道叠加上限。双击右边的人跳到 NPC 天赋页去改。");
            Item("同道 / 道侣 / 洞府", "游戏里同道、道侣（结缘）是两种关系：同道有人数上限（炼气3/筑基5/结丹10/元婴15/化神20），NPC 天赋要结为同道才生效；道侣是结缘关系。这页可以结为/解除同道、结缘/解除结缘、设主道侣、安排洞府（小重天·仙居楼）5 间房的住客，还能批量满好感、批量解锁天赋槽。双击某人可跳到 NPC 天赋页编辑。「显示」选【有专属结缘动画的女角色】可以列出 24 位有专属结缘剧情的女角色、你跟她们的进度和她们现在在哪（「位置」列读的是存档里她当前所在的场景；已死亡的标红，要先去【NPC】页复活）；想看动画就只把好感写到 500，再进游戏对这位角色用【结缘】（在这里直接结缘不会播放动画）。");
            Item("道途 / 灵根 / 善恶", "道途点、灵根点重置与修改，善恶值、魅力值、魔气值，五项探索属性（灵机、体魄、神识、辩道、医术）。最下面是灵根通玄：勾选哪些宗门已通玄（不用交道具），加成只在身为该宗门弟子时生效。");
            Item("属性 / 精力", "给攻击、防御、速度、暴击等属性加\"存档修改器\"加成（和吃果子的加成一样），可随时清除；修改当前精力、本层修为和储备修为、魂幡灵魂数；还能只改主角境界（属性、寿元保持不变，适合高难度突破卡住时用）。");
            Item("功法心法", "直接学会有秘籍的功法和心法（学心法时会和游戏一样建好技能槽）；下方可以学会辅助功法（同道的共鸣技能），并改共鸣境界（筑基 / 结丹共鸣加成）。");
            Item("背包物品", "添加物品、修改数量、删除物品。功法秘籍、丹药、未炼制法宝、璞石也能添加；任务物品会先确认。");
            Item("法宝词条", "修改法宝主属性和词条、改品阶、加词条槽、清除洗练待确认的词条。");
            Item("本命法宝", "查看本命法宝和祭炼进度，直接改四件本命法宝的温养次数（决定加多少生命和攻击）。");
            Item("灵宠图鉴", "全部灵宠在哪里、结契要什么信物、每阶的材料和可选灵技；一键把结契或培养要用的物品补进背包；已结契的灵宠可以直接改等阶。");
            Item("炼丹 / 炼器", "丹方图鉴（查漏补缺、来源提示、改药效词条：4 个槽，同一药效可重复、补录）、炼丹等级、丹炉、炼丹天赋、丹药服用次数重置（按游戏算实际上限：属性丹含道途【药力无穷】+3；并显示丹药累计永久属性）、属性丹当作没吃过（次数清零并扣掉加的属性，方便重新炼高品质的吃）；炼器等级与炼器天赋。");
            Item("声望 / 货币 / 难度", "灵石、宗门贡献、城镇贡献、15 个城镇和 10 个宗门的声望，地图迷雾全开，修改游戏难度（简单 / 困难 / 极难 / 地狱 / 灭世；灭世死亡会删档，会二次确认）。");

            Item("存档对比", "选两个存档（也可以选备份），列出哪里不一样。想改一个新东西时：在游戏里做这件事前后各存一次档，拿来一比，就知道它改了存档的哪里。");
            H2("四、常见问题");
            Item("改了没生效？", "确认改的是你在游戏里读取的那个存档；游戏开着时要重新读档。道途、天赋、装备带来的加成是游戏实时算的，编辑器里看不到。");
            Item("标着\"未验证\"是什么？", "这类物品/格式在你的存档里没出现过，无法 100% 确认格式，添加前会提醒，出问题可还原备份。");
            Item("丹方的来源提示准吗？", "丹方图鉴里选【只看炼丹秘境的丹方】，就只显示能在炼丹地图里找到的。来源取自游戏配置里物品的获取途径：标\"炼丹秘境\"的在炼丹地图里找；标\"奇遇获得\"或\"诸天开藏/百机堂\"的不在炼丹地图上。");
            Item("魔气值为什么不能改？", "要先在道途里学会魔修【吞魄入魔】。魔气达到上限会走火入魔、进入【堕入魔界】结局，所以最多只能设到上限减 1。");
            Item("存档时间显示 1970 年？", "那是旧版本（Gemini 版）的问题，新版本已修复。在游戏里重新存一次档即可。");

            rtb.SelectionStart = 0;
            rtb.ScrollToCaret();
        }

        private void BuildNpcTab(TabPage tab)
        {
            var split = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel1 };
            Shown += (s, e) => { try { split.SplitterDistance = Math.Max(400, split.Width - split.SplitterWidth - 735); } catch { } };   // 右侧内容 702 宽 + 竖滚动条

            // 左侧：NPC 搜索与列表
            var pnlLeft = split.Panel1;
            pnlLeft.Padding = new Padding(8);

            var lblSearch = new Label { Text = "搜索姓名/称号/ID/天赋：", Location = new Point(10, 14), AutoSize = true };
            txtSearchNpc = new TextBox { Location = new Point(175, 10), Width = 215 };
            txtSearchNpc.TextChanged += (s, e) => RefreshNpcListView();

            var btnClearSearch = new Button { Text = "清空", Location = new Point(396, 9), Size = new Size(56, 26) };
            btnClearSearch.Click += (s, e) => txtSearchNpc.Text = "";

            chkOnlyCompanion = new CheckBox { Text = "仅显示可结缘角色", Location = new Point(12, 42), AutoSize = true };
            chkOnlyCompanion.CheckedChanged += (s, e) => RefreshNpcListView();

            chkOnlyInSave = new CheckBox { Text = "仅显示当前存档已生成角色", Location = new Point(190, 42), AutoSize = true, Checked = true };
            chkOnlyInSave.CheckedChanged += (s, e) => RefreshNpcListView();

            chkOnlyDead = new CheckBox { Text = "仅显示已故", Location = new Point(380, 42), AutoSize = true, ForeColor = Color.FromArgb(160, 40, 40) };
            chkOnlyDead.CheckedChanged += (s, e) => RefreshNpcListView();

            lvNpcs = new ListView
            {
                Location = new Point(10, 70),
                Size = new Size(pnlLeft.Width - 20, pnlLeft.Height - 80),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = false
            };
            lvNpcs.Columns.Add("NPC ID", 68);
            lvNpcs.Columns.Add("姓名", 112);
            lvNpcs.Columns.Add("称号", 105);
            lvNpcs.Columns.Add("可结缘", 52);
            lvNpcs.Columns.Add("好感", 48);
            lvNpcs.Columns.Add("当前存档天赋 (✔=已解锁)", 260);
            lvNpcs.SelectedIndexChanged += (s, e) =>
            {
                if (lvNpcs.SelectedItems.Count > 0)
                {
                    int nid = (int)lvNpcs.SelectedItems[0].Tag;
                    SelectNpc(nid);
                }
            };

            pnlLeft.Controls.AddRange(new Control[] { lblSearch, txtSearchNpc, btnClearSearch, chkOnlyCompanion, chkOnlyInSave, chkOnlyDead, lvNpcs });

            // 右侧：NPC 天赋详情与天赋槽编辑
            var pnlRight = split.Panel2;
            pnlRight.Padding = new Padding(12);
            pnlRight.AutoScroll = true;

            lblNpcTitle = new Label
            {
                Text = "请在左侧列表中选择一个 NPC 角色",
                Location = new Point(12, 10),
                AutoSize = true,
                Font = new Font(Font.FontFamily, 12f, FontStyle.Bold),
                ForeColor = Color.FromArgb(25, 65, 120)
            };

            var lblIntimacy = new Label { Text = "当前好感度：", Location = new Point(420, 14), AutoSize = true };
            numNpcIntimacy = new NumericUpDown { Location = new Point(510, 10), Width = 85, Minimum = -9999, Maximum = MaxIntimacy, Value = 0 };
            var btnMaxIntimacy = new Button { Text = "满好感(500)", Location = new Point(602, 9), Size = new Size(98, 26) };
            btnMaxIntimacy.Click += (s, e) => numNpcIntimacy.Value = MaxIntimacy;

            txtNpcSheetRef = new TextBox
            {
                Location = new Point(12, 42),
                Size = new Size(690, 56),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(250, 250, 242),
                Text = "参考表信息将显示在这里..."
            };

            // 词条筛选工具条
            var grpFilter = new GroupBox
            {
                Text = "🔎 天赋下拉框快速筛选（筛选后在下方各槽位下拉框中选择）",
                Location = new Point(12, 104),
                Size = new Size(690, 56)
            };
            var lblFQ = new Label { Text = "品质筛选：", Location = new Point(12, 24), AutoSize = true };
            cmbFilterQuality = new ComboBox { Location = new Point(86, 20), Width = 140, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbFilterQuality.Items.AddRange(new object[] {
                "全部品质 (" + GameDatabase.TalentList.Count + ")",
                "5 - 仙品·红",
                "4 - 极品·金",
                "3 - 上品·紫",
                "2 - 良品·蓝",
                "1 - 凡品·绿"
            });
            cmbFilterQuality.SelectedIndex = 0;
            cmbFilterQuality.SelectedIndexChanged += (s, e) => RebuildTalentDropdowns();

            var lblFK = new Label { Text = "关键字过滤(搜名称/效果)：", Location = new Point(242, 24), AutoSize = true };
            txtFilterTalent = new TextBox { Location = new Point(416, 20), Width = 190 };
            txtFilterTalent.TextChanged += (s, e) => RebuildTalentDropdowns();

            var btnResetFilter = new Button { Text = "重置", Location = new Point(614, 19), Size = new Size(62, 26) };
            btnResetFilter.Click += (s, e) => { cmbFilterQuality.SelectedIndex = 0; txtFilterTalent.Text = ""; };
            grpFilter.Controls.AddRange(new Control[] { lblFQ, cmbFilterQuality, lblFK, txtFilterTalent, btnResetFilter });

            // 天赋槽编辑区
            int startY = 166;
            for (int i = 0; i < MaxTalentSlots; i++)
            {
                int slotIdx = i;
                var grpSlot = new GroupBox
                {
                    Text = string.Format("天赋槽 {0}", i + 1),
                    Location = new Point(12, startY + i * 102),
                    Size = new Size(690, 94)
                };

                chkSlotEnabled[i] = new CheckBox
                {
                    Text = "启用此槽位",
                    Location = new Point(14, 24),
                    AutoSize = true,
                    Checked = true
                };
                chkSlotEnabled[i].CheckedChanged += (s, e) =>
                {
                    bool en = chkSlotEnabled[slotIdx].Checked;
                    cmbSlotTalent[slotIdx].Enabled = en && !slotFixed[slotIdx];
                    chkSlotUnlocked[slotIdx].Enabled = en;
                };

                cmbSlotTalent[i] = new ComboBox
                {
                    Location = new Point(115, 20),
                    Width = 455,
                    DropDownStyle = ComboBoxStyle.DropDownList,
                    DropDownWidth = 650
                };
                cmbSlotTalent[i].SelectedIndexChanged += (s, e) => UpdateSlotDescLabel(slotIdx);

                chkSlotUnlocked[i] = new CheckBox
                {
                    Text = "已解锁生效",
                    Location = new Point(580, 23),
                    AutoSize = true,
                    Checked = true,
                    Font = new Font(Font, FontStyle.Bold),
                    ForeColor = Color.FromArgb(20, 110, 50)
                };

                lblSlotDesc[i] = new Label
                {
                    Text = "当前未选择天赋",
                    Location = new Point(14, 52),
                    Size = new Size(660, 36),
                    ForeColor = Color.FromArgb(70, 70, 70)
                };

                grpSlot.Controls.AddRange(new Control[] { chkSlotEnabled[i], cmbSlotTalent[i], chkSlotUnlocked[i], lblSlotDesc[i] });
                pnlRight.Controls.Add(grpSlot);
            }

            // 底部操作按钮：点击后写入选中的存档
            int btnY = startY + MaxTalentSlots * 102 + 6;
            btnUnlockAllSlots = new Button
            {
                Text = "🔓 一键全解锁并直接写入存档",
                Location = new Point(12, btnY),
                Size = new Size(210, 38)
            };
            btnUnlockAllSlots.Click += (s, e) =>
            {
                for (int i = 0; i < MaxTalentSlots; i++)
                    if (chkSlotEnabled[i].Checked) chkSlotUnlocked[i].Checked = true;
                ApplyCurrentNpcEditsAndWriteDisk(true);
            };

            btnRestoreDefaultSlots = new Button
            {
                Text = "🔄 恢复参考表默认配置",
                Location = new Point(230, btnY),
                Size = new Size(165, 38)
            };
            btnRestoreDefaultSlots.Click += (s, e) => RestoreSelectedNpcDefaultSlots();

            btnApplyNpc = new Button
            {
                Text = "应用此角色修改并写入存档",
                Location = new Point(403, btnY),
                Size = new Size(299, 38),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font(Font, FontStyle.Bold)
            };
            btnApplyNpc.Click += (s, e) => ApplyCurrentNpcEditsAndWriteDisk(true);

            // NPC 境界 / 寿元
            var grpRealm = new GroupBox { Text = "NPC 境界 / 寿元（单独写入）", Location = new Point(12, btnY + 46), Size = new Size(690, 64) };
            var lblLayer = new Label { Text = "境界：", Location = new Point(14, 28), AutoSize = true };
            cmbNpcLayer = new ComboBox { Location = new Point(60, 24), Width = 170, DropDownStyle = ComboBoxStyle.DropDownList, MaxDropDownItems = 20 };
            foreach (var li in MiscDatabase.Layers) cmbNpcLayer.Items.Add(li);
            var lblLife = new Label { Text = "寿元加成：", Location = new Point(244, 28), AutoSize = true };
            numNpcLifespan = new NumericUpDown { Location = new Point(316, 24), Width = 90, Minimum = -9999, Maximum = 99999 };
            var btnRealm = new Button { Text = "写入境界和寿元", Location = new Point(420, 21), Size = new Size(160, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnRealm.Click += (s, e) => SetNpcRealmAndWrite();
            grpRealm.Controls.AddRange(new Control[] { lblLayer, cmbNpcLayer, lblLife, numNpcLifespan, btnRealm });

            // NPC 生死状态 / 复活
            var grpAlive = new GroupBox { Text = "NPC 生死状态", Location = new Point(12, btnY + 118), Size = new Size(690, 64) };
            lblNpcAlive = new Label { Text = "—", Location = new Point(14, 28), AutoSize = true, Font = new Font(Font, FontStyle.Bold) };
            chkReviveLifespan = new CheckBox { Text = "同时寿元加成 +100", Location = new Point(250, 26), AutoSize = true, Checked = true };
            btnReviveNpc = new Button { Text = "复活此 NPC 并写入存档", Location = new Point(420, 21), Size = new Size(200, 30), BackColor = Color.FromArgb(150, 50, 40), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Enabled = false };
            btnReviveNpc.Click += (s, e) => ReviveSelectedNpcAndWrite();
            grpAlive.Controls.AddRange(new Control[] { lblNpcAlive, chkReviveLifespan, btnReviveNpc });

            // NPC 修炼结算卡住（吃不了丹药 / 开悟助道点不了）
            var grpGrowth = new GroupBox { Text = "修炼结算（吃不了丹药、开悟助道 / 传功点不了时用）", Location = new Point(12, btnY + 190), Size = new Size(690, 100) };
            lblNpcGrowth = new Label { Text = "—", Location = new Point(14, 24), Size = new Size(660, 34) };
            btnFixNpcGrowth = new Button { Text = "修复此 NPC", Location = new Point(14, 60), Size = new Size(160, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Enabled = false };
            btnFixNpcGrowth.Click += (s, e) => FixNpcGrowthAndWrite(false);
            var btnFixAllGrowth = new Button { Text = "检查并修复全部卡住的 NPC", Location = new Point(186, 60), Size = new Size(230, 30) };
            btnFixAllGrowth.Click += (s, e) => FixNpcGrowthAndWrite(true);
            grpGrowth.Controls.AddRange(new Control[] { lblNpcGrowth, btnFixNpcGrowth, btnFixAllGrowth });

            pnlRight.Controls.AddRange(new Control[] {
                lblNpcTitle, lblIntimacy, numNpcIntimacy, btnMaxIntimacy,
                txtNpcSheetRef, grpFilter,
                btnUnlockAllSlots, btnRestoreDefaultSlots, btnApplyNpc, grpRealm, grpAlive, grpGrowth
            });

            // 三个写入按钮固定在右下角，不用往下滚才找得到；其余内容在上面滚动
            var pnlNpcScroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = pnlRight.Padding };
            var pnlNpcActions = new Panel { Dock = DockStyle.Bottom, Height = 56 };
            pnlNpcActions.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 1, BackColor = ThemeBorder });
            var npcKids = pnlRight.Controls.Cast<Control>().ToList();
            pnlRight.Controls.Clear();
            pnlRight.AutoScroll = false;
            pnlRight.Padding = new Padding(0);
            foreach (var k in npcKids)
            {
                if (k == btnUnlockAllSlots || k == btnRestoreDefaultSlots || k == btnApplyNpc) { k.Top = 10; pnlNpcActions.Controls.Add(k); }
                else { if (k.Top > btnY) k.Top -= 46; pnlNpcScroll.Controls.Add(k); }
            }
            pnlRight.Controls.Add(pnlNpcScroll);
            pnlRight.Controls.Add(pnlNpcActions);

            RebuildTalentDropdowns();
            tab.Controls.Add(split);
        }

        private void BuildDaoTab(TabPage tab)
        {
            var pnl = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20) };

            var grpDao = new GroupBox
            {
                Text = "🧘 玩家道途点重置与修改（点按钮即写入选中存档）",
                Location = new Point(20, 16),
                Size = new Size(640, 440)
            };

            lblPlayerSummary = new Label
            {
                Text = "请先在顶部加载一个存档槽位。",
                Location = new Point(20, 30),
                Size = new Size(600, 48),
                Font = new Font(Font.FontFamily, 10.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(30, 65, 115)
            };

            var lblPts = new Label { Text = "当前可用道途点数 (talent_path_points)：", Location = new Point(20, 90), AutoSize = true };
            numPathPoints = new NumericUpDown { Location = new Point(305, 86), Width = 120, Minimum = 0, Maximum = 99999, Value = 0 };

            var btnApplyPts = new Button
            {
                Text = "修改道途点",
                Location = new Point(435, 84),
                Size = new Size(180, 30),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnApplyPts.Click += (s, e) => UpdatePlayerPathPointsOnly();

            var lblNodes = new Label { Text = "当前存档已点亮的道途节点列表 (tbtalentpathnode)：", Location = new Point(20, 128), AutoSize = true };
            lstLearnedNodes = new ListBox { Location = new Point(20, 152), Size = new Size(595, 215) };

            btnResetDaoPath = new Button
            {
                Text = "⚡ 一键重置道途（清空全部节点 + 全额返还道途点）",
                Location = new Point(20, 380),
                Size = new Size(595, 44),
                BackColor = Color.FromArgb(195, 85, 25),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font(Font.FontFamily, 10.5f, FontStyle.Bold)
            };
            btnResetDaoPath.Click += (s, e) => ResetPlayerDaoPath();

            grpDao.Controls.AddRange(new Control[] { lblPlayerSummary, lblPts, numPathPoints, btnApplyPts, lblNodes, lstLearnedNodes, btnResetDaoPath });

            var grpSpirit = new GroupBox
            {
                Text = "✨ 玩家灵根点重置与修改（点按钮即写入选中存档）",
                Location = new Point(680, 16),
                Size = new Size(500, 260)
            };

            lblSpiritSummary = new Label
            {
                Text = "当前各系灵根分配情况：未加载存档",
                Location = new Point(20, 32),
                Size = new Size(460, 75)
            };

            var lblSpRemain = new Label { Text = "当前剩余可用灵根点：", Location = new Point(20, 120), AutoSize = true };
            numSpiritPoints = new NumericUpDown { Location = new Point(185, 116), Width = 105, Minimum = 0, Maximum = 99999, Value = 0 };

            var btnUpdateSp = new Button
            {
                Text = "修改灵根点",
                Location = new Point(300, 114),
                Size = new Size(180, 30),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnUpdateSp.Click += (s, e) => UpdatePlayerSpiritPointsOnly();

            btnResetSpiritRoots = new Button
            {
                Text = "🔄 一键重置五系灵根（清空已加点数 + 全额返还）",
                Location = new Point(20, 175),
                Size = new Size(460, 44)
            };
            btnResetSpiritRoots.Click += (s, e) => ResetPlayerSpiritRoots();

            grpSpirit.Controls.AddRange(new Control[] { lblSpiritSummary, lblSpRemain, numSpiritPoints, btnUpdateSp, btnResetSpiritRoots });

            // ---- 善恶值 & 魅力值 ----
            var grpMisc = new GroupBox
            {
                Text = "⚖ 善恶值 && 魅力值 && 魔气值",
                Location = new Point(680, 290),
                Size = new Size(500, 318)
            };

            var lblAl = new Label { Text = "善恶值（正=善，负=恶）：", Location = new Point(20, 32), AutoSize = true };
            numAlignment = new NumericUpDown { Location = new Point(200, 28), Width = 110, Minimum = -999999, Maximum = 999999, Value = 0 };
            var btnAl = new Button
            {
                Text = "修改善恶值",
                Location = new Point(320, 26),
                Size = new Size(160, 30),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnAl.Click += (s, e) => SetAlignmentAndWrite();
            numAlignment.ValueChanged += (s, e) =>
            {
                long g, ev;
                GetAlignmentParts(out g, out ev);
                long cur = g + ev;
                if ((long)numAlignment.Value == cur) return;
                lblAlignmentInfo.Text = string.Format("当前 {0}（善值 {1} + 恶值 {2}）→ 改为 {3}，对应称号：{4}\r\n（≤-2000 万夫所指 / ≤-1000 臭名昭著 / ±999 无名之辈 / ≥1000 乐善好施 / ≥2000 德高望重）",
                    cur, g, ev, (long)numAlignment.Value, AlignmentTitle((long)numAlignment.Value));
            };
            lblAlignmentInfo = new Label { Location = new Point(20, 60), Size = new Size(465, 36), ForeColor = Color.FromArgb(45, 75, 110) };

            var lblCh = new Label { Text = "魅力值（存档内合计）：", Location = new Point(20, 112), AutoSize = true };
            numCharm = new NumericUpDown { Location = new Point(200, 108), Width = 110, Minimum = -99999, Maximum = 99999, Value = 0 };
            var btnCh = new Button
            {
                Text = "修改魅力值",
                Location = new Point(320, 106),
                Size = new Size(160, 30),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnCh.Click += (s, e) => SetCharmAndWrite();
            lblCharmInfo = new Label { Location = new Point(20, 140), Size = new Size(465, 58), ForeColor = Color.FromArgb(45, 75, 110) };

            var lblDq = new Label { Text = "魔气值（层）：", Location = new Point(20, 210), AutoSize = true };
            numDemonQi = new NumericUpDown { Location = new Point(200, 206), Width = 110, Minimum = 0, Maximum = 0, Value = 0 };
            var btnDq = new Button
            {
                Text = "修改魔气值",
                Location = new Point(320, 204),
                Size = new Size(160, 30),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnDq.Click += (s, e) => SetDemonQiAndWrite();
            chkDemonQiForce = new CheckBox { Text = "我知道风险：没学【吞魄入魔】也强行修改（最多 249）", Location = new Point(20, 238), AutoSize = true, ForeColor = Color.FromArgb(170, 70, 20), Visible = false };
            chkDemonQiForce.CheckedChanged += (s, e) => RefreshAlignmentCharmUI();
            lblDemonQiInfo = new Label { Location = new Point(20, 262), Size = new Size(465, 50), ForeColor = Color.FromArgb(45, 75, 110) };

            grpMisc.Controls.AddRange(new Control[] { lblAl, numAlignment, btnAl, lblAlignmentInfo, lblCh, numCharm, btnCh, lblCharmInfo,
                lblDq, numDemonQi, btnDq, chkDemonQiForce, lblDemonQiInfo });
            lblAlignmentInfo.Height = 54;
            foreach (Control c in grpMisc.Controls) if (c.Top >= 100) c.Top += 18;
            grpMisc.Height += 18;

            // ---- 五项探索属性 ----
            var grpExplore = new GroupBox
            {
                Text = "🧭 五项探索属性（填的是累计经验值）",
                Location = new Point(20, 464),
                Size = new Size(640, 136)
            };
            for (int i = 0; i < 5; i++)
            {
                var lbl = new Label { Text = ExploreNames[i], Location = new Point(14 + i * 124, 28), AutoSize = true };
                numExplore[i] = new NumericUpDown { Location = new Point(50 + i * 124, 24), Width = 72, Minimum = 0, Maximum = 99999 };
                numExplore[i].ValueChanged += (s, e) => UpdateExploreInfo();
                lblExploreLv[i] = new Label { Location = new Point(50 + i * 124, 52), AutoSize = true, ForeColor = Color.FromArgb(45, 75, 110) };
                grpExplore.Controls.Add(lblExploreLv[i]);
                grpExplore.Controls.Add(lbl);
                grpExplore.Controls.Add(numExplore[i]);
            }
            var btnExplore = new Button
            {
                Text = "修改五项属性",
                Location = new Point(14, 82),
                Size = new Size(140, 30),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnExplore.Click += (s, e) => SetExploreAndWrite();
            var btnExploreMax = new Button { Text = "全部填 5700(满级)", Location = new Point(160, 82), Size = new Size(130, 30) };
            btnExploreMax.Click += (s, e) => { for (int i = 0; i < 5; i++) numExplore[i].Value = ExploreLevelExp[ExploreLevelExp.Length - 1]; };
            lblExploreInfo = new Label { Location = new Point(300, 80), Size = new Size(334, 40), ForeColor = Color.FromArgb(45, 75, 110) };
            grpExplore.Controls.AddRange(new Control[] { btnExplore, btnExploreMax, lblExploreInfo });

            // ---- 灵根通玄 ----
            var grpAwaken = new GroupBox
            {
                Text = "🌀 灵根通玄（勾选 = 已通玄；加成只在身为该宗门弟子时生效）",
                Location = new Point(20, 640),
                Size = new Size(1160, 300)
            };
            clbAwaken = new CheckedListBox { Location = new Point(14, 26), Size = new Size(700, 200), CheckOnClick = true, HorizontalScrollbar = true };
            lblAwakenInfo = new Label { Location = new Point(730, 26), Size = new Size(415, 200), ForeColor = Color.FromArgb(45, 75, 110) };
            var btnAwaken = new Button
            {
                Text = "写入灵根通玄",
                Location = new Point(14, 238),
                Size = new Size(160, 32),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnAwaken.Click += (s, e) => SetSpiritRootAwakeningAndWrite();
            var btnAwakenAll = new Button { Text = "全部勾选", Location = new Point(184, 238), Size = new Size(100, 32) };
            btnAwakenAll.Click += (s, e) => { for (int i = 0; i < clbAwaken.Items.Count; i++) clbAwaken.SetItemChecked(i, true); };
            var btnAwakenNone = new Button { Text = "全部取消", Location = new Point(294, 238), Size = new Size(100, 32) };
            btnAwakenNone.Click += (s, e) => { for (int i = 0; i < clbAwaken.Items.Count; i++) clbAwaken.SetItemChecked(i, false); };
            var lblAwakenTip = new Label
            {
                Text = "游戏里需要在对应宗门找 NPC、交 1 件宗门道具才能通玄；这里勾上就等于已经办过，不扣道具。",
                Location = new Point(404, 246), AutoSize = true, ForeColor = Color.Gray
            };
            grpAwaken.Controls.AddRange(new Control[] { clbAwaken, lblAwakenInfo, btnAwaken, btnAwakenAll, btnAwakenNone, lblAwakenTip });

            pnl.AutoScroll = true;
            pnl.Controls.AddRange(new Control[] { grpDao, grpSpirit, grpMisc, grpExplore, grpAwaken });
            tab.Controls.Add(pnl);
        }

        // =========================================================================
        // 灵根通玄（tbsectspiritrootawakening：id = 宗门 id）
        // playerModel.awakened_spirit_root_sects 是已通玄的宗门 id 集合；
        // 战斗时游戏看「当前宗门」是否在集合里来决定给不给 buff，所以只改这个集合即可。
        // =========================================================================
        private CheckedListBox clbAwaken;
        private Label lblAwakenInfo;
        private const int SpiritRootSelfRefineNode = 1027; // 道途【灵根自炼】（散修用，结丹后生效）

        private sealed class AwakenItem
        {
            public int SectId; public string Root; public string Npc; public string ItemName; public string Effect;
            public override string ToString()
            {
                string sect; if (!MiscDatabase.Sects.TryGetValue(SectId, out sect)) sect = "宗门" + SectId;
                return string.Format("{0}【{1}】 — {2}   （NPC {3}，需 {4}）", sect, Root, Effect, Npc, ItemName);
            }
        }

        private static readonly AwakenItem[] AwakenItems =
        {
            new AwakenItem { SectId = 1, Root = "水", Npc = "姜玉衡", ItemName = "澄流珠", Effect = "水系伤害 +5%" },
            new AwakenItem { SectId = 2, Root = "火", Npc = "桑烬慈", ItemName = "赤岩火种", Effect = "火系伤害 +5%" },
            new AwakenItem { SectId = 3, Root = "土", Npc = "岳重山", ItemName = "定岳阵石", Effect = "土系伤害 +5%" },
            new AwakenItem { SectId = 4, Root = "木", Npc = "叶半夏", ItemName = "云露芝", Effect = "木系伤害 +5%" },
            new AwakenItem { SectId = 5, Root = "金", Npc = "燕惊鸿", ItemName = "剑魄砂", Effect = "金系伤害 +5%" },
            new AwakenItem { SectId = 6, Root = "冰灵根", Npc = "寒砚松", ItemName = "守界冰髓", Effect = "冰暴伤害 +15%，结丹水系固定伤害 +20%" },
            new AwakenItem { SectId = 7, Root = "阳灵根", Npc = "东方长旭", ItemName = "日精石", Effect = "炽痕伤害 +20%，破韧伤害 +10%" },
            new AwakenItem { SectId = 8, Root = "雷灵根", Npc = "夜流彻", ItemName = "雷纹晶", Effect = "雷罚伤害 +10%" },
            new AwakenItem { SectId = 9, Root = "暗灵根", Npc = "赫连孤", ItemName = "幽骨玉", Effect = "反击、反弹伤害 +10%" },
            new AwakenItem { SectId = 10, Root = "毒灵根", Npc = "温宛央", ItemName = "绛雾果", Effect = "藤毒伤害 +10%" },
        };

        private static HashSet<int> ReadIntSet(MsgPackNode arr)
        {
            var set = new HashSet<int>();
            if (arr != null && arr.Kind == MsgPackKind.Array && arr.ArrayItems != null)
                foreach (var it in arr.ArrayItems) set.Add(it.AsInt32(0));
            return set;
        }

        private static string SectNameOf(int id)
        {
            string s; return MiscDatabase.Sects.TryGetValue(id, out s) ? s : ("宗门" + id);
        }

        private void RefreshAwakeningUI()
        {
            if (clbAwaken == null) return;
            clbAwaken.Items.Clear();
            var pm = GetPlayerModelNode();
            if (pm == null || pm.Kind != MsgPackKind.Map) { lblAwakenInfo.Text = "未加载存档。"; return; }
            bool supported = pm.GetMapValue("awakened_spirit_root_sects") != null;
            var awakened = ReadIntSet(pm.GetMapValue("awakened_spirit_root_sects"));
            foreach (var a in AwakenItems) clbAwaken.Items.Add(a, awakened.Contains(a.SectId));

            var cs = pm.GetMapValue("current_sect_id");
            int curSect = cs != null ? cs.AsInt32(0) : 0;
            var sb = new StringBuilder();
            if (!supported) sb.AppendLine("⚠ 这个存档里还没有灵根通玄的数据（游戏版本较旧），写入时会自动补上。\r\n");
            if (curSect > 0)
            {
                sb.AppendLine(string.Format("当前宗门：{0}", SectNameOf(curSect)));
                var a = AwakenItems.FirstOrDefault(x => x.SectId == curSect);
                if (a != null)
                    sb.AppendLine(awakened.Contains(curSect)
                        ? string.Format("✔ 本宗已通玄，加成生效中：{0}", a.Effect)
                        : "✘ 本宗还没通玄，勾上本宗并写入后加成即生效。");
            }
            else
            {
                sb.AppendLine("当前是散修：宗门通玄加成都不生效（加入对应宗门后才生效）。");
                bool selfRefine = false;
                var tp = GetTalentPathNode();
                if (tp != null) selfRefine = ReadIntSet(tp.GetMapValue("talent_path_learned_nodes")).Contains(SpiritRootSelfRefineNode);
                sb.AppendLine(selfRefine
                    ? "道途【灵根自炼】已学：结丹后每层五行真意的伤害加成额外 +2.5 个百分点。"
                    : "散修可以在道途里学【灵根自炼】（6 点，结丹后生效）代替通玄。");
            }
            sb.AppendLine();
            sb.AppendLine(string.Format("已通玄：{0}", awakened.Count == 0 ? "无" : string.Join("、", awakened.OrderBy(x => x).Select(SectNameOf))));
            sb.AppendLine("每个宗门的通玄互不冲突，可以全部勾上；离开宗门不会丢失，重新加入后自动恢复。");
            lblAwakenInfo.Text = sb.ToString();
        }

        private void SetSpiritRootAwakeningAndWrite()
        {
            if (currentSlot == null || GetPlayerModelNode() == null) { MessageBox.Show(this, "请先加载存档。", "提示"); return; }
            var want = new HashSet<int>();
            foreach (var o in clbAwaken.CheckedItems) want.Add(((AwakenItem)o).SectId);

            ReloadIfDiskChanged();
            var pm = GetPlayerModelNode();
            if (pm == null) return;
            var have = ReadIntSet(pm.GetMapValue("awakened_spirit_root_sects"));
            var added = want.Where(x => !have.Contains(x)).OrderBy(x => x).ToList();
            var removed = have.Where(x => !want.Contains(x) && AwakenItems.Any(a => a.SectId == x)).OrderBy(x => x).ToList();
            if (added.Count == 0 && removed.Count == 0) { lblStatus.Text = "灵根通玄没有变化。"; RefreshAwakeningUI(); return; }

            // 保留表外的未知 id，只增删这 10 个宗门
            var final = have.Where(x => !removed.Contains(x)).Concat(added).Distinct().OrderBy(x => x).ToList();
            pm.SetMapValue("awakened_spirit_root_sects", MsgPackNode.CreateArray(final.Select(x => MsgPackNode.CreateInt(x)).ToList()));

            // 通玄过的宗门也标记为「听过介绍」，跟游戏里实际办理后的状态一致
            var heard = ReadIntSet(pm.GetMapValue("heard_spirit_root_awakening_intro_sects"));
            if (added.Any(x => !heard.Contains(x)) || pm.GetMapValue("heard_spirit_root_awakening_intro_sects") == null)
                pm.SetMapValue("heard_spirit_root_awakening_intro_sects",
                    MsgPackNode.CreateArray(heard.Concat(added).Distinct().OrderBy(x => x).Select(x => MsgPackNode.CreateInt(x)).ToList()));

            // 取消通玄的宗门如果是「上次离开时带着通玄的宗门」，清掉，免得重新加入时提示“通玄已恢复”
            var ld = pm.GetMapValue("last_departed_awakened_spirit_root_sect");
            if (ld != null && removed.Contains(ld.AsInt32(0))) pm.SetMapValue("last_departed_awakened_spirit_root_sect", MsgPackNode.CreateInt(0));
            else if (ld == null) pm.SetMapValue("last_departed_awakened_spirit_root_sect", MsgPackNode.CreateInt(0));

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshAwakeningUI();
            var parts = new List<string>();
            if (added.Count > 0) parts.Add("新增通玄：" + string.Join("、", added.Select(SectNameOf)));
            if (removed.Count > 0) parts.Add("取消通玄：" + string.Join("、", removed.Select(SectNameOf)));
            lblStatus.Text = string.Format("✅ {0}，已写入 [{1}]。", string.Join("；", parts), currentSlot.SlotName);
        }

        // =========================================================================
        // 6. 存档扫描、读取、实时监控与一键直写逻辑
        // =========================================================================
        private void ScanDefaultSaveSlots()
        {
            cmbSlots.Items.Clear();
            string localLow = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData", "LocalLow", "Nuverse", "WorldApart", "StorageV1", "1.0");
            var entries = new List<SaveSlotEntry>();

            if (Directory.Exists(localLow))
            {
                foreach (var userDir in Directory.GetDirectories(localLow))
                {
                    string slotsRoot = Path.Combine(userDir, "slots");
                    if (!Directory.Exists(slotsRoot)) continue;
                    foreach (var slotDir in Directory.GetDirectories(slotsRoot))
                    {
                        string gwPath = Path.Combine(slotDir, "gameworld.msgpack");
                        if (!File.Exists(gwPath)) continue;
                        entries.Add(ReadSlotEntry(slotDir, gwPath));
                    }
                }
            }

            foreach (var e in entries.OrderByDescending(x => File.GetLastWriteTimeUtc(x.GameWorldPath)))
            {
                cmbSlots.Items.Add(e);
            }

            if (cmbSlots.Items.Count > 0)
            {
                cmbSlots.SelectedIndex = 0;
            }
            else
            {
                lblStatus.Text = "未在默认路径找到存档，请点击【手动选档...】定位 gameworld.msgpack。";
            }
        }

        private SaveSlotEntry ReadSlotEntry(string slotDir, string gwPath)
        {
            var entry = new SaveSlotEntry
            {
                SlotFolder = slotDir,
                GameWorldPath = gwPath,
                MetaPath = Path.Combine(slotDir, "meta.msgpack"),
                SlotName = Path.GetFileName(slotDir),
                SaveTimeText = File.GetLastWriteTime(gwPath).ToString("yyyy-MM-dd HH:mm:ss")
            };

            if (File.Exists(entry.MetaPath))
            {
                try
                {
                    bool enc;
                    byte[] rawMeta = File.ReadAllBytes(entry.MetaPath);
                    byte[] plainMeta = SimpleSaveCrypto.DecryptOrPassThrough(rawMeta, out enc);
                    var metaNode = MsgPackNode.Parse(plainMeta);
                    if (metaNode.Kind == MsgPackKind.Map)
                    {
                        var cn = metaNode.GetMapValue("characterName") ?? metaNode.GetMapValue("CharacterName");
                        var rl = metaNode.GetMapValue("cultivationLevelText") ?? metaNode.GetMapValue("CultivationLevelText");
                        var gt = metaNode.GetMapValue("gameTimeText") ?? metaNode.GetMapValue("GameTimeText");
                        if (cn != null && !string.IsNullOrEmpty(cn.AsString())) entry.CharacterName = cn.AsString();
                        if (rl != null && !string.IsNullOrEmpty(rl.AsString())) entry.RealmText = rl.AsString();
                        if (gt != null && !string.IsNullOrEmpty(gt.AsString())) entry.GameTimeText = gt.AsString();

                        // 结丹期版本起 meta 不再写这两段文字（为 nil），改成存层级 id 和年月日，这里自己拼出来
                        if (string.IsNullOrEmpty(entry.RealmText))
                        {
                            var lid = metaNode.GetMapValue("cultivateLayerId");
                            int layerId = lid != null ? lid.AsInt32(0) : 0;
                            var layer = layerId > 0 ? MiscDatabase.Layers.FirstOrDefault(x => x.Id == layerId) : null;
                            if (layer != null) entry.RealmText = layer.Name;
                        }
                        if (string.IsNullOrEmpty(entry.GameTimeText))
                        {
                            var gy = metaNode.GetMapValue("gameYear"); var gm = metaNode.GetMapValue("gameMonth"); var gd = metaNode.GetMapValue("gameDay");
                            if (gy != null && gm != null && gd != null && gy.AsInt32(0) > 0)
                                entry.GameTimeText = string.Format("第{0}年{1}月{2}日", gy.AsInt32(0), gm.AsInt32(0), gd.AsInt32(0));
                        }
                    }
                }
                catch { }
            }
            return entry;
        }

        private void BrowseSaveFile()
        {
            using (var ofd = new OpenFileDialog())
            {
                ofd.Title = "选择《不问凡尘》存档文件 gameworld.msgpack";
                ofd.Filter = "不问凡尘存档 (gameworld.msgpack)|gameworld.msgpack|所有 msgpack 文件 (*.msgpack)|*.msgpack|所有文件 (*.*)|*.*";
                string initDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData", "LocalLow", "Nuverse", "WorldApart");
                if (Directory.Exists(initDir)) ofd.InitialDirectory = initDir;

                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    string dir = Path.GetDirectoryName(ofd.FileName);
                    var entry = ReadSlotEntry(dir, ofd.FileName);
                    cmbSlots.Items.Insert(0, entry);
                    cmbSlots.SelectedIndex = 0;
                }
            }
        }

        private void LoadSelectedSlot(bool preserveLockedEdits)
        {
            var entry = cmbSlots.SelectedItem as SaveSlotEntry;
            if (entry == null) return;

            try
            {
                int prevSelectedNpc = selectedNpcId;
                byte[] rawBytes = File.ReadAllBytes(entry.GameWorldPath);
                byte[] plainBytes = SimpleSaveCrypto.DecryptOrPassThrough(rawBytes, out currentWasEncrypted);
                rootNode = MsgPackNode.Parse(plainBytes);
                currentSlot = entry;
                lastKnownDiskWriteUtc = File.GetLastWriteTimeUtc(entry.GameWorldPath);

                if (!preserveLockedEdits)
                    lockedNpcEdits.Clear();

                IndexSaveNpcs();

                if (preserveLockedEdits)
                {
                    ReapplyLockedEditsToRootNode();
                }

                RefreshDaoTabUI();
                RefreshNpcListView();

                if (prevSelectedNpc > 0 && saveNpcMap.ContainsKey(prevSelectedNpc))
                {
                    SelectNpc(prevSelectedNpc);
                }
                else if (lvNpcs.Items.Count > 0)
                {
                    lvNpcs.Items[0].Selected = true;
                }

                UpdateHeaderInfo();
                UpdateUndoButton();
                lblStatus.Text = string.Format("已加载存档 [{0}] ({1}) — 存档内 NPC 共 {2} 名。",
                    entry.SlotName, entry.CharacterName, saveNpcMap.Count);
                var verWarn = CheckSaveVersion();
                if (verWarn != null) lblStatus.Text = verWarn;
            }
            catch (Exception ex)
            {
                lblStatus.Text = "读取存档失败（如果游戏正在写入，请稍后点【刷新】重试）：" + ex.Message;
            }
        }

        private void IndexSaveNpcs()
        {
            saveNpcMap.Clear();
            if (rootNode == null || rootNode.Kind != MsgPackKind.Map) return;

            var npcsNode = rootNode.GetMapValue("npcs") ?? rootNode.GetMapValue("NpcModels");
            if (npcsNode == null) return;

            if (npcsNode.Kind == MsgPackKind.Map && npcsNode.MapEntries != null)
            {
                foreach (var kv in npcsNode.MapEntries)
                    AddNpcNodeIfValid(kv.Value);
            }
            else if (npcsNode.Kind == MsgPackKind.Array && npcsNode.ArrayItems != null)
            {
                foreach (var item in npcsNode.ArrayItems)
                    AddNpcNodeIfValid(item);
            }
        }

        private void AddNpcNodeIfValid(MsgPackNode npcNode)
        {
            if (npcNode == null || npcNode.Kind != MsgPackKind.Map) return;
            var cfgIdNode = npcNode.GetMapValue("npcCfgId") ?? npcNode.GetMapValue("NpcCfgId");
            if (cfgIdNode != null)
            {
                int cfgId = cfgIdNode.AsInt32(-1);
                if (cfgId > 0)
                    saveNpcMap[cfgId] = npcNode;
            }
        }

        // 后台监控：只盯【当前选中的这一个存档文件】。
        // 游戏重新写入它之后，若开启了锁定，就把 NPC 天赋修改重新套上并写回同一个文件。绝不读写其他存档。
        private void OnLiveWatchTimerTick(object sender, EventArgs e)
        {
            if (isWritingDisk || currentSlot == null) return;
            if (!chkAutoLockEdits.Checked || lockedNpcEdits.Count == 0) return;

            try
            {
                if (!File.Exists(currentSlot.GameWorldPath)) return;
                DateTime wt = File.GetLastWriteTimeUtc(currentSlot.GameWorldPath);
                if (wt <= lastKnownDiskWriteUtc.AddSeconds(1.0)) return;

                // 文件可能还在被游戏写入：解密/校验失败会抛异常，留到下一次 Tick 再试
                ReloadCurrentSlotFromDisk();
                ReapplyLockedEditsToRootNode();
                WriteCurrentSaveImmediately(false);

                RefreshDaoTabUI();
                RefreshNpcListView();
                lblStatus.Text = string.Format("{0} 检测到游戏重新写入了存档 [{1}]，已把 {2} 名 NPC 的天赋修改重新写回。",
                    DateTime.Now.ToString("HH:mm:ss"), currentSlot.SlotName, lockedNpcEdits.Count);
            }
            catch
            {
            }
        }

        // 从磁盘重新读取当前选中的存档（只读这一个文件）
        private void ReloadCurrentSlotFromDisk()
        {
            byte[] rawBytes = File.ReadAllBytes(currentSlot.GameWorldPath);
            bool enc;
            byte[] plainBytes = SimpleSaveCrypto.DecryptOrPassThrough(rawBytes, out enc);
            rootNode = MsgPackNode.Parse(plainBytes);
            currentWasEncrypted = enc;
            lastKnownDiskWriteUtc = File.GetLastWriteTimeUtc(currentSlot.GameWorldPath);
            IndexSaveNpcs();
        }

        // 操作前：如果游戏在这期间写过这个存档，先读入最新内容，避免把游戏的新进度冲掉
        private void ReloadIfDiskChanged()
        {
            if (currentSlot == null || !File.Exists(currentSlot.GameWorldPath)) return;
            if (File.GetLastWriteTimeUtc(currentSlot.GameWorldPath) <= lastKnownDiskWriteUtc) return;
            ReloadCurrentSlotFromDisk();
            if (chkAutoLockEdits.Checked)
                ReapplyLockedEditsToRootNode();
        }

        private void ReapplyLockedEditsToRootNode()
        {
            // 只重新套用天赋槽；好感度是游戏里会正常变化的数值，不锁定
            foreach (var kv in lockedNpcEdits)
                ApplyPendingEditToAst(kv.Value, false);
        }

        // =========================================================================
        // 7. 玩家道途点 & 灵根重置逻辑
        // =========================================================================
        private MsgPackNode GetPlayerModelNode()
        {
            if (rootNode == null || rootNode.Kind != MsgPackKind.Map) return null;
            return rootNode.GetMapValue("playerModel") ?? rootNode.GetMapValue("PlayerModel");
        }

        private MsgPackNode GetTalentPathNode()
        {
            var pm = GetPlayerModelNode();
            if (pm == null || pm.Kind != MsgPackKind.Map) return null;
            return pm.GetMapValue("talent_path") ?? pm.GetMapValue("talentPath");
        }

        private void RefreshDaoTabUI()
        {
            RefreshBagListView();
            RefreshAlignmentCharmUI();
            RefreshExploreUI();
            RefreshArtifactList();
            RefreshPetTab();
            if (mainTabs != null && mainTabs.SelectedTab == talentDexPage) RefreshTalentDex();
            RefreshAttrTab();
            RefreshRepTab();
            RefreshLearnTab();
            RefreshCompanionList();
            RefreshAlchemyTab();
            RefreshDifficultyUI();
            RefreshAwakeningUI();
            var pm = GetPlayerModelNode();
            var tp = GetTalentPathNode();
            if (pm == null || tp == null || tp.Kind != MsgPackKind.Map)
            {
                lblPlayerSummary.Text = "未在当前存档中找到玩家道途数据 (talent_path)。";
                lstLearnedNodes.Items.Clear();
                return;
            }

            string pName = (pm.GetMapValue("playerName") != null ? pm.GetMapValue("playerName").AsString() : null) ?? currentSlot.CharacterName;
            var ptsNode = tp.GetMapValue("talent_path_points") ?? tp.GetMapValue("PathPoints");
            int currentPts = ptsNode != null ? ptsNode.AsInt32(0) : 0;

            var learnedNode = tp.GetMapValue("talent_path_learned_nodes") ?? tp.GetMapValue("LearnedNodeIds");
            var learnedIds = new List<int>();
            if (learnedNode != null && learnedNode.Kind == MsgPackKind.Array && learnedNode.ArrayItems != null)
            {
                foreach (var item in learnedNode.ArrayItems)
                    learnedIds.Add(item.AsInt32(0));
            }

            int totalSpent = 0;
            lstLearnedNodes.Items.Clear();
            foreach (int nid in learnedIds)
            {
                DaoPathNodeInfo info;
                if (GameDatabase.DaoNodes.TryGetValue(nid, out info))
                {
                    totalSpent += info.Cost;
                    lstLearnedNodes.Items.Add(string.Format("[{0}] {1} (ID:{2}, 消耗:{3}点) — {4}",
                        info.PathName, info.Name, info.Id, info.Cost, info.Desc));
                }
                else
                {
                    lstLearnedNodes.Items.Add(string.Format("道途节点 ID:{0} (未知配置消耗)", nid));
                }
            }

            numPathPoints.Value = Math.Max(0, Math.Min(99999, currentPts));
            lblPlayerSummary.Text = string.Format(
                "角色名：{0}   |   当前剩余道途点：{1} 点\r\n已点亮道途节点：{2} 个（累计已消耗：{3} 点，重置后总可用：{4} 点）",
                pName, currentPts, learnedIds.Count, totalSpent, currentPts + totalSpent);

            var spRemainNode = tp.GetMapValue("spirit_point_remain") ?? tp.GetMapValue("SpiritPointRemain");
            int spRemain = spRemainNode != null ? spRemainNode.AsInt32(0) : 0;
            numSpiritPoints.Value = Math.Max(0, Math.Min(99999, spRemain));

            var spMapNode = tp.GetMapValue("spirit_root_point_map") ?? tp.GetMapValue("SpiritRootPoints");
            int spSpent = 0;
            var spParts = new List<string>();
            string[] elemNames = { "", "金", "木", "水", "火", "土" };
            if (spMapNode != null && spMapNode.Kind == MsgPackKind.Map && spMapNode.MapEntries != null)
            {
                foreach (var kv in spMapNode.MapEntries)
                {
                    int eid = kv.Key.AsInt32(0);
                    int val = kv.Value.AsInt32(0);
                    spSpent += val;
                    string ename = (eid >= 1 && eid <= 5) ? elemNames[eid] : ("元素" + eid);
                    spParts.Add(string.Format("{0}:{1}", ename, val));
                }
            }
            lblSpiritSummary.Text = string.Format(
                "当前已分配灵根点：{0} （合计已投：{1} 点）\r\n当前剩余可用灵根点：{2} 点（重置后总可用：{3} 点）",
                spParts.Count > 0 ? string.Join("  ", spParts) : "无",
                spSpent, spRemain, spRemain + spSpent);
        }

        private Tuple<int, int, int> ExecuteDaoPathResetOnAst()
        {
            var pm = GetPlayerModelNode();
            var tp = GetTalentPathNode();
            if (pm == null || tp == null) return Tuple.Create(0, 0, 0);

            var ptsNode = tp.GetMapValue("talent_path_points");
            int currentPts = ptsNode != null ? ptsNode.AsInt32(0) : 0;

            var learnedNode = tp.GetMapValue("talent_path_learned_nodes");
            int refund = 0;
            int learnedCount = 0;
            if (learnedNode != null && learnedNode.Kind == MsgPackKind.Array && learnedNode.ArrayItems != null)
            {
                learnedCount = learnedNode.ArrayItems.Count;
                foreach (var item in learnedNode.ArrayItems)
                {
                    int nid = item.AsInt32(0);
                    DaoPathNodeInfo info;
                    if (GameDatabase.DaoNodes.TryGetValue(nid, out info))
                        refund += info.Cost;
                }
                learnedNode.ArrayItems.Clear();
                learnedNode.MarkModified();
            }

            var grantedNode = tp.GetMapValue("talent_path_granted_core_passives");
            if (grantedNode != null && grantedNode.Kind == MsgPackKind.Map && grantedNode.MapEntries != null && grantedNode.MapEntries.Count > 0)
            {
                var revokedPassiveIds = new HashSet<long>();
                foreach (var kv in grantedNode.MapEntries)
                    revokedPassiveIds.Add(kv.Value.AsInt64(-1));

                var combatNode = pm.GetMapValue("combat");
                if (combatNode != null && combatNode.Kind == MsgPackKind.Map)
                {
                    var learnedPassives = combatNode.GetMapValue("learned_core_passives");
                    if (learnedPassives != null && learnedPassives.Kind == MsgPackKind.Array && learnedPassives.ArrayItems != null)
                    {
                        learnedPassives.ArrayItems.RemoveAll(x => revokedPassiveIds.Contains(x.AsInt64(-2)));
                        learnedPassives.MarkModified();
                    }
                    // core_passive_slots 实际结构是 Map: { 1: {slot_index, core_passive_id}, 2: {...}, 3: {...} }
                    // 被收回的心法如果正装备着，换成一个仍然已学、且没装备的心法；实在没有才置 0
                    var passiveSlots = combatNode.GetMapValue("core_passive_slots");
                    if (passiveSlots != null && passiveSlots.Kind == MsgPackKind.Map && passiveSlots.MapEntries != null)
                    {
                        var stillLearned = new List<long>();
                        if (learnedPassives != null && learnedPassives.ArrayItems != null)
                            foreach (var x in learnedPassives.ArrayItems) stillLearned.Add(x.AsInt64(-2));

                        var equipped = new HashSet<long>();
                        foreach (var kv in passiveSlots.MapEntries)
                        {
                            var idNode = kv.Value.Kind == MsgPackKind.Map ? kv.Value.GetMapValue("core_passive_id") : null;
                            if (idNode != null) equipped.Add(idNode.AsInt64(-2));
                        }

                        foreach (var kv in passiveSlots.MapEntries)
                        {
                            var idNode = kv.Value.Kind == MsgPackKind.Map ? kv.Value.GetMapValue("core_passive_id") : null;
                            if (idNode == null || !revokedPassiveIds.Contains(idNode.AsInt64(-2))) continue;

                            long replacement = 0;
                            foreach (var cand in stillLearned)
                            {
                                if (cand > 0 && !equipped.Contains(cand)) { replacement = cand; break; }
                            }
                            if (replacement > 0) equipped.Add(replacement);
                            idNode.SetIntValue(replacement);
                        }
                    }
                }

                grantedNode.MapEntries.Clear();
                grantedNode.MarkModified();
            }

            int newTotal = currentPts + refund;
            if (ptsNode != null)
                ptsNode.SetIntValue(newTotal);
            else
                tp.SetMapValue("talent_path_points", MsgPackNode.CreateInt(newTotal));

            return Tuple.Create(learnedCount, refund, newTotal);
        }

        private void ResetPlayerDaoPath()
        {
            if (currentSlot == null) return;
            if (MessageBox.Show(this, "确定要清空全部已学道途节点，并返还消耗的道途点吗？\n（会立即写入选中的存档，写入前自动备份）",
                    "确认重置道途", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            ReloadIfDiskChanged();
            var res = ExecuteDaoPathResetOnAst();
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();

            lblStatus.Text = string.Format("✅ 已重置道途并写入 [{3}]：清空 {0} 个节点，返还 {1} 点，当前可用 {2} 点。",
                res.Item1, res.Item2, res.Item3, currentSlot.SlotName);
        }

        private void ExecuteSetPathPointsOnAst(int val)
        {
            var tp = GetTalentPathNode();
            if (tp == null) return;
            var ptsNode = tp.GetMapValue("talent_path_points");
            if (ptsNode != null)
                ptsNode.SetIntValue(val);
            else
                tp.SetMapValue("talent_path_points", MsgPackNode.CreateInt(val));
        }

        private void UpdatePlayerPathPointsOnly()
        {
            if (currentSlot == null) return;
            int val = (int)numPathPoints.Value;
            ReloadIfDiskChanged();
            ExecuteSetPathPointsOnAst(val);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已将可用道途点改为 {0} 点并写入 [{1}]。", val, currentSlot.SlotName);
        }

        private Tuple<int, int> ExecuteSpiritResetOnAst()
        {
            var tp = GetTalentPathNode();
            if (tp == null) return Tuple.Create(0, 0);

            var spRemainNode = tp.GetMapValue("spirit_point_remain");
            int spRemain = spRemainNode != null ? spRemainNode.AsInt32(0) : 0;

            var spMapNode = tp.GetMapValue("spirit_root_point_map");
            int refund = 0;
            if (spMapNode != null && spMapNode.Kind == MsgPackKind.Map && spMapNode.MapEntries != null)
            {
                foreach (var kv in spMapNode.MapEntries)
                {
                    refund += kv.Value.AsInt32(0);
                    kv.Value.SetIntValue(0);
                }
                spMapNode.MarkModified();
            }

            int newTotal = spRemain + refund;
            if (spRemainNode != null)
                spRemainNode.SetIntValue(newTotal);
            else
                tp.SetMapValue("spirit_point_remain", MsgPackNode.CreateInt(newTotal));

            return Tuple.Create(refund, newTotal);
        }

        private void ResetPlayerSpiritRoots()
        {
            if (currentSlot == null) return;
            if (MessageBox.Show(this, "确定要清空五系灵根已加的点数，并全部返还吗？\n（会立即写入选中的存档，写入前自动备份）",
                    "确认重置灵根", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            ReloadIfDiskChanged();
            var res = ExecuteSpiritResetOnAst();
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已重置五系灵根并写入 [{2}]：返还 {0} 点，当前可用 {1} 点。", res.Item1, res.Item2, currentSlot.SlotName);
        }

        private void ExecuteSetSpiritPointsOnAst(int val)
        {
            var tp = GetTalentPathNode();
            if (tp == null) return;
            var spRemainNode = tp.GetMapValue("spirit_point_remain");
            if (spRemainNode != null)
                spRemainNode.SetIntValue(val);
            else
                tp.SetMapValue("spirit_point_remain", MsgPackNode.CreateInt(val));
        }

        private void UpdatePlayerSpiritPointsOnly()
        {
            if (currentSlot == null) return;
            int val = (int)numSpiritPoints.Value;
            ReloadIfDiskChanged();
            ExecuteSetSpiritPointsOnAst(val);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已将剩余灵根点改为 {0} 点并写入 [{1}]。", val, currentSlot.SlotName);
        }

        // =========================================================================
        // 8. NPC 列表与天赋槽位可视化编辑逻辑
        // =========================================================================
        private void RebuildTalentDropdowns()
        {
            int qFilter = cmbFilterQuality.SelectedIndex > 0 ? (6 - cmbFilterQuality.SelectedIndex) : 0;
            string kw = (txtFilterTalent.Text ?? "").Trim();

            filteredTalents = GameDatabase.TalentList.Where(t =>
            {
                if (qFilter > 0 && t.Quality != qFilter) return false;
                if (!string.IsNullOrEmpty(kw))
                {
                    if (t.Name.IndexOf(kw, StringComparison.OrdinalIgnoreCase) < 0 &&
                        t.Desc.IndexOf(kw, StringComparison.OrdinalIgnoreCase) < 0 &&
                        t.Id.ToString().IndexOf(kw, StringComparison.OrdinalIgnoreCase) < 0)
                        return false;
                }
                return true;
            }).ToList();

            for (int i = 0; i < MaxTalentSlots; i++)
            {
                var prev = cmbSlotTalent[i].SelectedItem as TalentInfo;
                int prevId = prev != null ? prev.Id : -1;

                cmbSlotTalent[i].BeginUpdate();
                cmbSlotTalent[i].Items.Clear();

                var listForSlot = new List<TalentInfo>(filteredTalents);
                if (prevId > 0 && !listForSlot.Any(x => x.Id == prevId) && GameDatabase.Talents.ContainsKey(prevId))
                {
                    listForSlot.Insert(0, GameDatabase.Talents[prevId]);
                }

                foreach (var t in listForSlot)
                    cmbSlotTalent[i].Items.Add(t);

                if (prevId > 0)
                {
                    for (int k = 0; k < cmbSlotTalent[i].Items.Count; k++)
                    {
                        if (((TalentInfo)cmbSlotTalent[i].Items[k]).Id == prevId)
                        {
                            cmbSlotTalent[i].SelectedIndex = k;
                            break;
                        }
                    }
                }
                else if (cmbSlotTalent[i].Items.Count > 0)
                {
                    cmbSlotTalent[i].SelectedIndex = 0;
                }
                cmbSlotTalent[i].EndUpdate();
                UpdateSlotDescLabel(i);
            }
        }

        private void UpdateSlotDescLabel(int slotIdx)
        {
            var t = cmbSlotTalent[slotIdx].SelectedItem as TalentInfo;
            if (t == null)
            {
                lblSlotDesc[slotIdx].Text = "未选择天赋";
                return;
            }
            string warn = t.PreviewOnly ? "⚠️ 注意：这是官方未实装的占位天赋（敬请期待 / ？？？），没有效果，建议换成正式天赋！" : "";
            lblSlotDesc[slotIdx].Text = string.Format("效果：{0} {1}", t.Desc, warn);
            lblSlotDesc[slotIdx].ForeColor = t.PreviewOnly ? Color.FromArgb(180, 60, 20) : Color.FromArgb(45, 75, 110);
        }

        private void RefreshNpcListView()
        {
            string kw = (txtSearchNpc.Text ?? "").Trim();
            bool onlyComp = chkOnlyCompanion.Checked;
            bool onlyInSave = chkOnlyInSave.Checked;

            lvNpcs.BeginUpdate();
            lvNpcs.Items.Clear();

            foreach (var npc in GameDatabase.NpcList)
            {
                bool inSave = saveNpcMap.ContainsKey(npc.Id);
                if (onlyInSave && !inSave) continue;
                if (onlyComp && !npc.CanBeDaoCompanion) continue;
                int ws = GetNpcWorldStatus(npc.Id);
                if (chkOnlyDead != null && chkOnlyDead.Checked && ws != NpcWorldStatusDead) continue;

                string saveTalentsSummary = GetNpcSaveTalentsSummary(npc.Id);
                if (!string.IsNullOrEmpty(kw))
                {
                    bool match = npc.Id.ToString().Contains(kw) ||
                                 npc.Name.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 npc.Title.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 saveTalentsSummary.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 npc.SheetSlotsSummary.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!match) continue;
                }

                int intimacy = GetNpcSaveIntimacy(npc.Id);
                var item = new ListViewItem(npc.Id.ToString());
                item.Tag = npc.Id;
                item.SubItems.Add(ws == NpcWorldStatusDead ? npc.Name + "（已故）" : npc.Name);
                item.SubItems.Add(string.IsNullOrEmpty(npc.Title) ? "—" : npc.Title);
                item.SubItems.Add(npc.CanBeDaoCompanion ? "是" : "否");
                item.SubItems.Add(inSave ? intimacy.ToString() : "—");
                item.SubItems.Add(saveTalentsSummary);

                if (lockedNpcEdits.ContainsKey(npc.Id))
                    item.BackColor = Color.FromArgb(215, 245, 222);
                if (ws == NpcWorldStatusDead)
                    item.ForeColor = Color.FromArgb(160, 40, 40);

                lvNpcs.Items.Add(item);
            }

            lvNpcs.EndUpdate();
        }

        private int GetNpcSaveIntimacy(int npcId)
        {
            MsgPackNode npcNode;
            if (!saveNpcMap.TryGetValue(npcId, out npcNode)) return 0;
            var intNode = npcNode.GetMapValue("intimacy") ?? npcNode.GetMapValue("Intimacy");
            return intNode != null ? intNode.AsInt32(0) : 0;
        }

        private string GetNpcSaveTalentsSummary(int npcId)
        {
            MsgPackNode npcNode;
            if (!saveNpcMap.TryGetValue(npcId, out npcNode))
                return "(未在当前存档)";

            var talentNode = npcNode.GetMapValue("talent") ?? npcNode.GetMapValue("Talent");
            if (talentNode == null || talentNode.Kind != MsgPackKind.Map)
                return "(尚未生成天赋槽)";

            var slotsNode = talentNode.GetMapValue("slots") ?? talentNode.GetMapValue("Slots");
            if (slotsNode == null || slotsNode.Kind != MsgPackKind.Array || slotsNode.ArrayItems == null || slotsNode.ArrayItems.Count == 0)
                return "(空槽位)";

            var parts = new List<string>();
            foreach (var s in slotsNode.ArrayItems)
            {
                if (s.Kind != MsgPackKind.Map) continue;
                var sidNode = s.GetMapValue("slot_id") ?? s.GetMapValue("SlotId");
                var tidNode = s.GetMapValue("talent_id") ?? s.GetMapValue("TalentId");
                int sid = sidNode != null ? sidNode.AsInt32(0) : 0;
                int tid = tidNode != null ? tidNode.AsInt32(0) : 0;
                var unlNode = s.GetMapValue("unlocked") ?? s.GetMapValue("IsUnlocked");
                bool unl = unlNode != null && unlNode.AsBool(false);

                TalentInfo tinfo;
                string tname = GameDatabase.Talents.TryGetValue(tid, out tinfo) ? tinfo.Name : tid.ToString();
                parts.Add(string.Format("{0}:{1}{2}", sid, tname, unl ? "✔" : "🔒"));
            }
            return string.Join(" | ", parts);
        }

        private void SelectNpc(int npcId)
        {
            selectedNpcId = npcId;
            NpcConfigInfo cfg;
            if (!GameDatabase.Npcs.TryGetValue(npcId, out cfg)) return;

            bool inSave = saveNpcMap.ContainsKey(npcId);
            lblNpcTitle.Text = string.Format("{0} ({1}) — ID: {2}  [{3}]",
                cfg.Name,
                string.IsNullOrEmpty(cfg.Title) ? "无称号" : cfg.Title,
                cfg.Id,
                cfg.CanBeDaoCompanion ? "可结缘" : "不可结缘");
            bool isDead = GetNpcWorldStatus(npcId) == NpcWorldStatusDead;
            if (isDead) lblNpcTitle.Text += " 【已故】";
            lblNpcTitle.ForeColor = isDead ? Color.FromArgb(160, 40, 40) : Color.FromArgb(25, 65, 120);

            txtNpcSheetRef.Text = string.Format(
                "【参考表原始天赋槽】：{0}\r\n【参考表解锁条件】：{1}",
                string.IsNullOrEmpty(cfg.SheetSlotsSummary) ? "见游戏内置配置" : cfg.SheetSlotsSummary,
                string.IsNullOrEmpty(cfg.SheetUnlockCond) ? "无特殊条件" : cfg.SheetUnlockCond);

            numNpcIntimacy.Enabled = inSave;
            numNpcIntimacy.Value = inSave ? Math.Max(-9999, Math.Min(MaxIntimacy, GetNpcSaveIntimacy(npcId))) : 0;

            var currentSlots = new Dictionary<int, Tuple<int, bool>>();
            if (inSave)
            {
                var npcNode = saveNpcMap[npcId];
                var talentNode = npcNode.GetMapValue("talent") ?? npcNode.GetMapValue("Talent");
                if (talentNode != null && talentNode.Kind == MsgPackKind.Map)
                {
                    var slotsNode = talentNode.GetMapValue("slots") ?? talentNode.GetMapValue("Slots");
                    if (slotsNode != null && slotsNode.Kind == MsgPackKind.Array && slotsNode.ArrayItems != null)
                    {
                        foreach (var s in slotsNode.ArrayItems)
                        {
                            if (s.Kind != MsgPackKind.Map) continue;
                            var sidNode = s.GetMapValue("slot_id") ?? s.GetMapValue("SlotId");
                            var tidNode = s.GetMapValue("talent_id") ?? s.GetMapValue("TalentId");
                            int sid = sidNode != null ? sidNode.AsInt32(0) : 0;
                            int tid = tidNode != null ? tidNode.AsInt32(0) : 0;
                            var unlNode = s.GetMapValue("unlocked") ?? s.GetMapValue("IsUnlocked");
                            bool unl = unlNode != null && unlNode.AsBool(false);
                            if (sid >= 1 && sid <= MaxTalentSlots && tid > 0)
                                currentSlots[sid] = Tuple.Create(tid, unl);
                        }
                    }
                }
            }

            PopulateSlotControls(cfg, currentSlots);
            LoadNpcRealmControls(npcId);
            LoadNpcAliveControls(npcId);
            LoadNpcGrowthControls(npcId);
        }

        private void PopulateSlotControls(NpcConfigInfo cfg, Dictionary<int, Tuple<int, bool>> currentSlots)
        {
            for (int i = 0; i < MaxTalentSlots; i++)
            {
                int slotId = i + 1;
                var cfgSlot = cfg.Slots.FirstOrDefault(x => x.SlotId == slotId);
                Tuple<int, bool> saved;
                bool hasSaved = currentSlots.TryGetValue(slotId, out saved);
                slotFixed[i] = cfgSlot != null && cfgSlot.InitType == 0 && cfgSlot.FixedTalentId > 0;
                slotFixedTalentId[i] = slotFixed[i] ? cfgSlot.FixedTalentId : 0;
                slotFixedInSave[i] = slotFixed[i] && hasSaved;

                if (slotFixed[i])
                {
                    // 固定天赋：永远显示配置里的那个天赋，只能改"是否解锁"
                    // 游戏还没生成这个槽（比如境界不够）就保持不动，不提前塞进去
                    chkSlotEnabled[i].Checked = hasSaved;
                    SelectTalentInCombo(cmbSlotTalent[i], cfgSlot.FixedTalentId);
                    chkSlotUnlocked[i].Checked = hasSaved && saved.Item2;
                }
                else if (hasSaved)
                {
                    chkSlotEnabled[i].Checked = true;
                    SelectTalentInCombo(cmbSlotTalent[i], saved.Item1);
                    chkSlotUnlocked[i].Checked = saved.Item2;
                }
                else if (cfgSlot != null)
                {
                    // 配置里有、但游戏还没生成的槽（NPC 境界还没到）：默认不启用，免得"一键全解锁"顺手塞进去；
                    // 想提前加，自己勾"启用此槽位"。默认天赋避开这个 NPC 其他槽已用的天赋
                    chkSlotEnabled[i].Checked = false;
                    var used = new HashSet<int>(currentSlots.Values.Select(x => x.Item1));
                    int defaultTid = cfgSlot.FixedTalentId > 0 ? cfgSlot.FixedTalentId
                        : GameDatabase.TalentList.Where(t => !t.PreviewOnly && !used.Contains(t.Id)).Select(t => t.Id).DefaultIfEmpty(106001).First();
                    SelectTalentInCombo(cmbSlotTalent[i], defaultTid);
                    chkSlotUnlocked[i].Checked = false;
                }
                else
                {
                    chkSlotEnabled[i].Checked = false;
                    chkSlotUnlocked[i].Checked = false;
                }

                cmbSlotTalent[i].Enabled = chkSlotEnabled[i].Checked && !slotFixed[i];
                chkSlotEnabled[i].Enabled = !slotFixed[i];
                chkSlotUnlocked[i].Enabled = chkSlotEnabled[i].Checked;
                var grp = cmbSlotTalent[i].Parent as GroupBox;
                if (grp != null)
                {
                    grp.Text = slotFixed[i] ? string.Format(slotFixedInSave[i] ? "天赋槽 {0}  ■ 固定天赋（游戏设定，不能更换）" : "天赋槽 {0}  ■ 固定天赋（游戏还没生成这个槽，保持不动）", slotId)
                             : (cfgSlot != null && cfgSlot.InitType == 1
                                 ? string.Format(hasSaved ? "天赋槽 {0}  ◇ 随机天赋（可自由修改）" : "天赋槽 {0}  ◇ 随机天赋（游戏还没生成这个槽；要提前加上请勾“启用此槽位”）", slotId)
                                 : "天赋槽 " + slotId);
                    grp.ForeColor = slotFixed[i] ? Color.FromArgb(150, 90, 20) : SystemColors.ControlText;
                }
                UpdateSlotDescLabel(i);
            }
        }

        private void SelectTalentInCombo(ComboBox cmb, int talentId)
        {
            for (int i = 0; i < cmb.Items.Count; i++)
            {
                if (((TalentInfo)cmb.Items[i]).Id == talentId)
                {
                    cmb.SelectedIndex = i;
                    return;
                }
            }
            TalentInfo t;
            if (!GameDatabase.Talents.TryGetValue(talentId, out t))
            {
                // 存档里有、但内置天赋表里没有的天赋：放一个占位项，保留原 ID，避免沿用上一个 NPC 的选择而写错
                t = new TalentInfo { Id = talentId, Name = "未知天赋", Quality = 1, Category = 0, Desc = "内置表中没有此天赋，保持原样" };
            }
            cmb.Items.Insert(0, t);
            cmb.SelectedIndex = 0;
        }

        private void RestoreSelectedNpcDefaultSlots()
        {
            if (selectedNpcId <= 0) return;
            NpcConfigInfo cfg;
            if (!GameDatabase.Npcs.TryGetValue(selectedNpcId, out cfg)) return;
            PopulateSlotControls(cfg, new Dictionary<int, Tuple<int, bool>>());
        }

        // 写好感。max_intimacy 是"好感开关"：还没真正结识的 NPC 是 0，游戏读档时会把好感压到 0 以内，
        // 所以改成正数好感时要同时把 max_intimacy 打开到 500（和游戏里结识后的值一样）。返回是否有改动。
        private static bool SetNpcIntimacyNode(MsgPackNode npcNode, int value)
        {
            bool changed = false;
            int v = Math.Min(MaxIntimacy, value);
            var intNode = npcNode.GetMapValue("intimacy");
            if (intNode == null) { npcNode.SetMapValue("intimacy", MsgPackNode.CreateInt(v)); changed = true; }
            else if (intNode.AsInt64(long.MinValue) != v) { intNode.SetIntValue(v); changed = true; }
            if (v > 0)
            {
                var maxNode = npcNode.GetMapValue("max_intimacy");
                if (maxNode == null) { npcNode.SetMapValue("max_intimacy", MsgPackNode.CreateInt(MaxIntimacy)); changed = true; }
                else if (maxNode.AsInt64(0) < MaxIntimacy) { maxNode.SetIntValue(MaxIntimacy); changed = true; }
            }
            return changed;
        }

        private void ApplyPendingEditToAst(NpcPendingEdit edit, bool applyIntimacy)
        {
            MsgPackNode npcNode;
            if (!saveNpcMap.TryGetValue(edit.NpcId, out npcNode)) return;

            if (applyIntimacy)
            {
                SetNpcIntimacyNode(npcNode, edit.Intimacy);
            }

            var talentNode = npcNode.GetMapValue("talent");

            // 记录原有槽位：天赋没换的槽位保留原来的解锁进度 (completed_conditions)
            var oldSlots = new Dictionary<int, MsgPackNode>();
            if (talentNode != null && talentNode.Kind == MsgPackKind.Map)
            {
                var oldSlotsNode = talentNode.GetMapValue("slots");
                if (oldSlotsNode != null && oldSlotsNode.Kind == MsgPackKind.Array && oldSlotsNode.ArrayItems != null)
                {
                    foreach (var os in oldSlotsNode.ArrayItems)
                    {
                        if (os.Kind != MsgPackKind.Map) continue;
                        var sidNode = os.GetMapValue("slot_id");
                        if (sidNode != null) oldSlots[sidNode.AsInt32(0)] = os;
                    }
                }
            }

            var newSlotsList = new List<MsgPackNode>();
            foreach (var s in edit.Slots)
            {
                MsgPackNode keptConditions = null;
                MsgPackNode old;
                if (oldSlots.TryGetValue(s.SlotId, out old))
                {
                    var oldTid = old.GetMapValue("talent_id");
                    var oldCond = old.GetMapValue("completed_conditions");
                    if (oldTid != null && oldTid.AsInt32(0) == s.TalentId && oldCond != null)
                        keptConditions = oldCond;
                }

                var slotMap = MsgPackNode.CreateMap();
                slotMap.SetMapValue("slot_id", MsgPackNode.CreateInt(s.SlotId));
                slotMap.SetMapValue("talent_id", MsgPackNode.CreateInt(s.TalentId));
                slotMap.SetMapValue("unlocked", MsgPackNode.CreateBool(s.Unlocked));
                slotMap.SetMapValue("completed_conditions", keptConditions ?? MsgPackNode.CreateArray());
                newSlotsList.Add(slotMap);
            }

            // 界面只管 1..MaxTalentSlots 号槽；存档里更高编号的槽（以后游戏再加的）原样保留，不能丢
            foreach (var kv in oldSlots.OrderBy(x => x.Key))
                if (kv.Key > MaxTalentSlots) newSlotsList.Add(kv.Value);

            if (talentNode == null || talentNode.Kind != MsgPackKind.Map)
            {
                talentNode = MsgPackNode.CreateMap();
                npcNode.SetMapValue("talent", talentNode);
            }
            talentNode.SetMapValue("slots", MsgPackNode.CreateArray(newSlotsList));
        }

        private int GetNpcSaveSlotCount(int npcId)
        {
            MsgPackNode npcNode;
            if (!saveNpcMap.TryGetValue(npcId, out npcNode)) return 0;
            var talentNode = npcNode.GetMapValue("talent");
            if (talentNode == null || talentNode.Kind != MsgPackKind.Map) return 0;
            var slotsNode = talentNode.GetMapValue("slots");
            if (slotsNode == null || slotsNode.Kind != MsgPackKind.Array || slotsNode.ArrayItems == null) return 0;
            return slotsNode.ArrayItems.Count;
        }

        private void ApplyCurrentNpcEditsAndWriteDisk(bool writeImmediately)
        {
            if (selectedNpcId <= 0) return;
            if (!saveNpcMap.ContainsKey(selectedNpcId))
            {
                MessageBox.Show(this, "该 NPC 当前不在已加载的存档中，无法直接写入。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var usedTalentIds = new HashSet<int>();
            var pending = new NpcPendingEdit
            {
                NpcId = selectedNpcId,
                Intimacy = (int)numNpcIntimacy.Value
            };

            for (int i = 0; i < MaxTalentSlots; i++)
            {
                TalentInfo t;
                if (slotFixed[i])
                {
                    if (!slotFixedInSave[i]) continue;   // 游戏还没生成的固定槽：不写
                    // 固定天赋槽：不管界面上是什么，都写回配置里的固定天赋
                    if (!GameDatabase.Talents.TryGetValue(slotFixedTalentId[i], out t))
                        t = new TalentInfo { Id = slotFixedTalentId[i], Name = "固定天赋", Desc = "" };
                }
                else
                {
                    if (!chkSlotEnabled[i].Checked) continue;
                    t = cmbSlotTalent[i].SelectedItem as TalentInfo;
                    if (t == null) continue;
                }

                if (!usedTalentIds.Add(t.Id))
                {
                    MessageBox.Show(this,
                        string.Format("同一个 NPC 的不同天赋槽不能配置相同的天赋【{0} ({1})】！\n（游戏底层校验 NpcTalentQuery.EvaluateCore 会拒绝同角色重复词条）\n\n请为天赋槽 {2} 选择另一个不同的天赋。", t.Name, t.Id, i + 1),
                        "防冲突校验提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                pending.Slots.Add(new NpcSlotEditItem
                {
                    SlotId = i + 1,
                    TalentId = t.Id,
                    Unlocked = chkSlotUnlocked[i].Checked
                });
            }

            if (GetNpcSaveSlotCount(selectedNpcId) == 0 && pending.Slots.Count > 0)
            {
                if (MessageBox.Show(this,
                        "这个 NPC 在存档里原本没有任何天赋槽（游戏还没给他生成）。\n强行加上后游戏会怎么处理无法保证。\n\n确定还要写入吗？",
                        "提醒", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                    return;
            }

            lockedNpcEdits[selectedNpcId] = pending;

            ReloadIfDiskChanged();
            ApplyPendingEditToAst(pending, true);

            if (writeImmediately)
            {
                if (!WriteCurrentSaveImmediately(false)) return;
            }

            foreach (ListViewItem item in lvNpcs.Items)
            {
                if ((int)item.Tag == selectedNpcId)
                {
                    item.SubItems[4].Text = pending.Intimacy.ToString();
                    item.SubItems[5].Text = GetNpcSaveTalentsSummary(selectedNpcId);
                    item.BackColor = Color.FromArgb(215, 245, 222);
                    break;
                }
            }

            NpcConfigInfo cfg = GameDatabase.Npcs[selectedNpcId];
            lblStatus.Text = string.Format("✅ 已把【{0} ({1})】的天赋与好感写入 [{2}]（本次共改了 {3} 名角色）。",
                cfg.Name, selectedNpcId, currentSlot.SlotName, lockedNpcEdits.Count);
        }

        // =========================================================================
        // 8.4 善恶值 & 魅力值
        //   善恶值：playerModel.player_prop_evil（整数，正=善，负=恶，称号阈值见 tbalignmenttitle）
        //   魅力值：属性 ID 6 = base_attrs[6] + growth_attrs[6] + permanent_attrs[6] 里所有加成
        //     permanent_attrs[6] 每条：[来源类型, 来源键, 实例键, 属性ID, 数值(float), 时间ticks, 显示名]
        //     本工具只增删一条显示名为"存档修改器"的加成，不动吃果子等真实加成
        // =========================================================================
        private const int CharmAttrId = 6;
        private const string EditorModifierName = "存档修改器";

        private static string AlignmentTitle(long v)
        {
            if (v <= -2000) return "万夫所指";
            if (v <= -1000) return "臭名昭著";
            if (v < 1000) return "无名之辈";
            if (v < 2000) return "乐善好施";
            return "德高望重";
        }

        private MsgPackNode GetCombatNode()
        {
            var pm = GetPlayerModelNode();
            var c = pm != null ? pm.GetMapValue("combat") : null;
            return (c != null && c.Kind == MsgPackKind.Map) ? c : null;
        }

        private static bool IsEditorModifier(MsgPackNode entry)
        {
            return entry != null && entry.Kind == MsgPackKind.Array && entry.ArrayItems != null && entry.ArrayItems.Count >= 7
                && entry.ArrayItems[6].Kind == MsgPackKind.String && entry.ArrayItems[6].StrVal == EditorModifierName;
        }

        // 返回：基础, 成长, 真实永久加成合计, 本工具加成合计
        private double[] GetCharmBreakdown()
        {
            var r = new double[4];
            var c = GetCombatNode();
            if (c == null) return null;
            var b = c.GetMapValue("base_attrs");
            var g = c.GetMapValue("growth_attrs");
            var bv = b != null ? b.GetMapValueByInt(CharmAttrId) : null;
            var gv = g != null ? g.GetMapValueByInt(CharmAttrId) : null;
            r[0] = bv != null ? bv.AsDouble(0) : 0;
            r[1] = gv != null ? gv.AsDouble(0) : 0;
            var pa = c.GetMapValue("permanent_attrs");
            var list = pa != null ? pa.GetMapValueByInt(CharmAttrId) : null;
            if (list != null && list.Kind == MsgPackKind.Array && list.ArrayItems != null)
            {
                foreach (var e in list.ArrayItems)
                {
                    if (e.Kind != MsgPackKind.Array || e.ArrayItems == null || e.ArrayItems.Count < 5) continue;
                    double v = e.ArrayItems[4].AsDouble(0);
                    if (IsEditorModifier(e)) r[3] += v; else r[2] += v;
                }
            }
            return r;
        }

        private void RefreshAlignmentCharmUI()
        {
            if (numAlignment == null) return;
            long good, evil;
            bool hasAl = GetAlignmentParts(out good, out evil);
            long alv = good + evil;
            numAlignment.Value = Math.Max(numAlignment.Minimum, Math.Min(numAlignment.Maximum, alv));
            lblAlignmentInfo.Text = !hasAl ? "存档里没找到善恶值。" : string.Format(
                "= 善值 {0} + 恶值 {1}　对应称号：{2}\r\n（≤-2000 万夫所指 / ≤-1000 臭名昭著 / ±999 无名之辈 / ≥1000 乐善好施 / ≥2000 德高望重）",
                good, evil, AlignmentTitle(alv));

            RefreshDemonQiUI();

            var cb = GetCharmBreakdown();
            if (cb == null)
            {
                lblCharmInfo.Text = "存档里没找到魅力数据。";
                return;
            }
            double total = cb[0] + cb[1] + cb[2] + cb[3];
            numCharm.Value = (decimal)Math.Max(-99999, Math.Min(99999, Math.Round(total)));
            lblCharmInfo.Text = string.Format("组成：基础 {0} + 成长 {1} + 吃果子等永久加成 {2} + 本工具调整 {3} = {4}\r\n" +
                "注意：道途节点、天赋等加成是游戏实时计算的，不在存档里，游戏里显示的数值会再加上它们。",
                cb[0], cb[1], cb[2], cb[3], total);
        }

        // ---- 五项探索属性 ----
        //   playerModel.interact_attributes = { 1001 灵机, 1002 体魄, 1003 神识, 1004 辩道, 1005 医术 }，值是累计经验
        //   升级经验表来自 tbinteractattribute（五项相同）；各境界有上限：炼气 600 / 筑基 1500 / 结丹 2700 / 元婴 5700
        private static readonly int[] ExploreIds = { 1001, 1002, 1003, 1004, 1005 };
        private static readonly string[] ExploreNames = { "灵机", "体魄", "神识", "辩道", "医术" };
        private static readonly int[] ExploreLevelExp = { 100, 200, 300, 400, 500, 600, 750, 900, 1050, 1200, 1350, 1500, 1700, 1900, 2100, 2300, 2500, 2700, 3100, 3500, 4000, 4500, 5100, 5700 };

        private static int ExploreLevel(long exp)
        {
            int lv = 1;
            foreach (var t in ExploreLevelExp) if (exp >= t) lv++;
            return lv;
        }

        private MsgPackNode GetExploreNode()
        {
            var pm = GetPlayerModelNode();
            var n = pm != null ? pm.GetMapValue("interact_attributes") : null;
            return (n != null && n.Kind == MsgPackKind.Map) ? n : null;
        }

        private bool refreshingExplore = false;

        private void RefreshExploreUI()
        {
            if (numExplore[0] == null) return;
            var n = GetExploreNode();
            refreshingExplore = true;
            for (int i = 0; i < 5; i++)
            {
                var v = n != null ? n.GetMapValueByInt(ExploreIds[i]) : null;
                long exp = v != null ? v.AsInt64(0) : 0;
                numExplore[i].Value = Math.Max(0, Math.Min(numExplore[i].Maximum, exp));
                numExplore[i].Enabled = n != null;
            }
            refreshingExplore = false;
            UpdateExploreInfo();
        }

        private void UpdateExploreInfo()
        {
            if (refreshingExplore || lblExploreInfo == null) return;
            var parts = new List<string>();
            for (int i = 0; i < 5; i++) lblExploreLv[i].Text = "Lv." + ExploreLevel((long)numExplore[i].Value);
            lblExploreInfo.Text = "各境界上限：炼气 600 / 筑基 1500 / 结丹 2700 / 元婴 5700，超出的部分游戏可能要突破后才认。";
        }

        private void SetExploreAndWrite()
        {
            if (currentSlot == null) return;
            var vals = new long[5];
            for (int i = 0; i < 5; i++) vals[i] = (long)numExplore[i].Value;
            ReloadIfDiskChanged();
            var n = GetExploreNode();
            if (n == null)
            {
                MessageBox.Show(this, "存档里没找到探索属性数据。", "错误");
                return;
            }
            for (int i = 0; i < 5; i++)
            {
                var v = n.GetMapValueByInt(ExploreIds[i]);
                if (v != null)
                {
                    if (v.AsInt64(long.MinValue) != vals[i]) v.SetIntValue(vals[i]);
                }
                else
                {
                    var key = MsgPackNode.CreateInt(ExploreIds[i]);
                    var val = MsgPackNode.CreateInt(vals[i]);
                    key.Parent = n; val.Parent = n;
                    n.MapEntries.Add(new KeyValuePair<MsgPackNode, MsgPackNode>(key, val));
                    n.MarkModified();
                }
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已写入五项探索属性（{0}）到 [{1}]。",
                string.Join("，", Enumerable.Range(0, 5).Select(i => ExploreNames[i] + " " + vals[i])), currentSlot.SlotName);
        }

        // ---- 魔气值 ----
        //   playerModel.demonic_cultivator.current_demonic_qi（整数，单位：层）
        //   上限来自魔修道途：901 吞魄入魔 = 初始上限 250；902/903/905/907 各 +25；908/909/911 各 +50
        //   魔气达到上限会走火入魔、进入【堕入魔界】结局，所以最多只允许设到 上限-1
        private static readonly Dictionary<int, int> DemonQiCapNodes = new Dictionary<int, int>
        {
            { 901, 250 }, { 902, 25 }, { 903, 25 }, { 905, 25 }, { 907, 25 }, { 908, 50 }, { 909, 50 }, { 911, 50 }
        };
        private const int DemonQiForcedMax = 249;

        private MsgPackNode GetDemonicNode()
        {
            var pm = GetPlayerModelNode();
            var d = pm != null ? pm.GetMapValue("demonic_cultivator") : null;
            return (d != null && d.Kind == MsgPackKind.Map) ? d : null;
        }

        // 返回魔气上限；没学吞魄入魔返回 0
        private int GetDemonQiCap()
        {
            var tp = GetTalentPathNode();
            var learned = tp != null ? tp.GetMapValue("talent_path_learned_nodes") : null;
            if (learned == null || learned.Kind != MsgPackKind.Array || learned.ArrayItems == null) return 0;
            var ids = new HashSet<int>(learned.ArrayItems.Select(x => x.AsInt32(0)));
            if (!ids.Contains(901)) return 0;
            int cap = 0;
            foreach (var kv in DemonQiCapNodes)
                if (ids.Contains(kv.Key)) cap += kv.Value;
            return cap;
        }

        private void RefreshDemonQiUI()
        {
            if (numDemonQi == null) return;
            var d = GetDemonicNode();
            if (d == null)
            {
                numDemonQi.Enabled = false;
                chkDemonQiForce.Visible = false;
                lblDemonQiInfo.Text = "存档里没找到魔气数据。";
                return;
            }
            var qiNode = d.GetMapValue("current_demonic_qi");
            long qi = qiNode != null ? qiNode.AsInt64(0) : 0;
            var pendNode = d.GetMapValue("demon_realm_transition_pending");
            bool pending = pendNode != null && pendNode.AsBool(false);
            int cap = GetDemonQiCap();

            int maxAllowed;
            string info;
            if (cap > 0)
            {
                maxAllowed = cap - 1;
                chkDemonQiForce.Visible = false;
                info = string.Format("当前 {0} 层，上限 {1} 层（由已学魔修道途算出）。最多可设 {2} 层，达到上限会走火入魔、进入【堕入魔界】结局。", qi, cap, maxAllowed);
            }
            else
            {
                chkDemonQiForce.Visible = true;
                maxAllowed = chkDemonQiForce.Checked ? DemonQiForcedMax : 0;
                info = string.Format("当前 {0} 层。你还没学魔修道途【吞魄入魔】，魔气系统没有开启，上限不确定，随便改可能直接触发【堕入魔界】结局。", qi);
            }
            if (pending) info += "\r\n⚠ 存档里标记了\"即将堕入魔界\"。";

            numDemonQi.Enabled = maxAllowed > 0 || qi > 0;
            numDemonQi.Maximum = Math.Max(maxAllowed, (int)Math.Min(qi, int.MaxValue));
            numDemonQi.Value = Math.Max(0, Math.Min(numDemonQi.Maximum, qi));
            lblDemonQiInfo.Text = info;
        }

        private void SetDemonQiAndWrite()
        {
            if (currentSlot == null) return;
            long v = (long)numDemonQi.Value;
            ReloadIfDiskChanged();
            var d = GetDemonicNode();
            if (d == null)
            {
                MessageBox.Show(this, "存档里没找到魔气数据。", "错误");
                return;
            }
            int cap = GetDemonQiCap();
            long maxAllowed = cap > 0 ? cap - 1 : (chkDemonQiForce.Checked ? DemonQiForcedMax : 0);
            if (v > maxAllowed)
            {
                MessageBox.Show(this, string.Format("魔气最多只能设到 {0} 层，再高会走火入魔、进入【堕入魔界】结局。", maxAllowed), "超出上限");
                RefreshDemonQiUI();
                return;
            }
            if (cap == 0 && v > 0 && MessageBox.Show(this,
                    "你还没学魔修道途【吞魄入魔】，游戏的魔气上限不确定。\n修改后有可能一进游戏就走火入魔、进入【堕入魔界】结局。\n\n写入前会自动备份，出问题可以用【还原备份】恢复。\n确定要写入吗？",
                    "风险提醒", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;

            var qiNode = d.GetMapValue("current_demonic_qi");
            if (qiNode != null) qiNode.SetIntValue(v);
            else d.SetMapValue("current_demonic_qi", MsgPackNode.CreateInt(v));

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把魔气值改为 {0} 层，并写入 [{1}]。", v, currentSlot.SlotName);
        }

        // 善恶值 = behavior_value.player_good（善值，≥0）+ behavior_value.player_evil（恶值，≤0）
        // 游戏配置里善恶变化就是分成 playerGoodDelta / playerEvilDelta(负数) 两部分记的
        // （早期开发版误改的是 player_prop_evil，那个字段所有存档都是固定 800，不是善恶值）
        private const long PlayerPropEvilDefault = 800;

        private MsgPackNode GetBehaviorValueNode()
        {
            var pm = GetPlayerModelNode();
            var bv = pm != null ? pm.GetMapValue("behavior_value") : null;
            return (bv != null && bv.Kind == MsgPackKind.Map) ? bv : null;
        }

        private bool GetAlignmentParts(out long good, out long evil)
        {
            good = 0; evil = 0;
            var bv = GetBehaviorValueNode();
            if (bv == null) return false;
            var g = bv.GetMapValue("player_good");
            var e = bv.GetMapValue("player_evil");
            if (g == null && e == null) return false;
            good = g != null ? g.AsInt64(0) : 0;
            evil = e != null ? e.AsInt64(0) : 0;
            return true;
        }

        private void SetAlignmentAndWrite()
        {
            if (currentSlot == null) return;
            long target = (long)numAlignment.Value;
            ReloadIfDiskChanged();
            var bv = GetBehaviorValueNode();
            if (bv == null)
            {
                MessageBox.Show(this, "存档里没找到善恶值数据。", "错误");
                return;
            }
            long good, evil;
            GetAlignmentParts(out good, out evil);

            // 尽量保留原来的恶值，只调善值；目标比现有恶值还低时，善值清零、恶值=目标
            long newGood, newEvil;
            if (target - evil >= 0) { newGood = target - evil; newEvil = evil; }
            else { newGood = 0; newEvil = target; }

            var gNode = bv.GetMapValue("player_good");
            if (gNode != null) gNode.SetIntValue(newGood); else bv.SetMapValue("player_good", MsgPackNode.CreateInt(newGood));
            var eNode = bv.GetMapValue("player_evil");
            if (eNode != null) eNode.SetIntValue(newEvil); else bv.SetMapValue("player_evil", MsgPackNode.CreateInt(newEvil));

            // 顺手把旧版本误改的 player_prop_evil 恢复成原值 800
            var pm = GetPlayerModelNode();
            var wrong = pm != null ? pm.GetMapValue("player_prop_evil") : null;
            bool restored = false;
            if (wrong != null && wrong.AsInt64(PlayerPropEvilDefault) != PlayerPropEvilDefault)
            {
                wrong.SetIntValue(PlayerPropEvilDefault);
                restored = true;
            }

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把善恶值改为 {0}（善值 {1} + 恶值 {2}，{3}）{4}，并写入 [{5}]。",
                target, newGood, newEvil, AlignmentTitle(target), restored ? "，并修复了旧版误改的字段" : "", currentSlot.SlotName);
        }

        private void SetCharmAndWrite()
        {
            if (currentSlot == null) return;
            double desired = (double)numCharm.Value;
            ReloadIfDiskChanged();
            var c = GetCombatNode();
            var cb = GetCharmBreakdown();
            if (c == null || cb == null)
            {
                MessageBox.Show(this, "存档里没找到魅力数据。", "错误");
                return;
            }
            double needed = desired - (cb[0] + cb[1] + cb[2]);   // 本工具那一条需要的数值

            var pa = c.GetMapValue("permanent_attrs");
            if (pa == null || pa.Kind != MsgPackKind.Map)
            {
                MessageBox.Show(this, "存档里没找到永久属性加成数据，无法修改魅力。", "错误");
                return;
            }
            var list = pa.GetMapValueByInt(CharmAttrId);
            if (list == null || list.Kind != MsgPackKind.Array)
            {
                list = MsgPackNode.CreateArray();
                var key = MsgPackNode.CreateInt(CharmAttrId);
                key.Parent = pa;
                list.Parent = pa;
                pa.MapEntries.Add(new KeyValuePair<MsgPackNode, MsgPackNode>(key, list));
                pa.MarkModified();
            }

            // 去掉旧的本工具加成，再按需要加一条新的
            list.ArrayItems.RemoveAll(IsEditorModifier);
            if (Math.Abs(needed) > 0.0001)
            {
                var entry = MsgPackNode.CreateArray(new List<MsgPackNode>
                {
                    MsgPackNode.CreateInt(5),                                          // 来源类型：物品（和吃果子相同）
                    MsgPackNode.CreateString("item:220004"),                           // 来源键：用真实存在的魅力果(石衣果)ID，避免游戏查不到来源
                    MsgPackNode.CreateString("item:0:" + Guid.NewGuid().ToString("N")),// 实例键（唯一）
                    MsgPackNode.CreateInt(CharmAttrId),                                // 属性 ID：魅力
                    MsgPackNode.CreateFloat((float)needed),                            // 数值
                    MsgPackNode.CreateInt(DateTime.Now.Ticks),                         // 时间
                    MsgPackNode.CreateString(EditorModifierName)                       // 显示名
                });
                entry.Parent = list;
                list.ArrayItems.Add(entry);
            }
            list.MarkModified();

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把存档内魅力合计改为 {0}（本工具加成 {1:+0;-0;0}），并写入 [{2}]。", desired, needed, currentSlot.SlotName);
        }

        // =========================================================================
        // 8.5 背包物品：查看 / 修改数量 / 添加新物品
        //   存档里 bag.items 每一格是 [格式编号, {字段}]：
        //   0=普通物品  2=法宝(带词条)  3=丹药(带药效)  4=璞石  5=功法/心法
        //   只允许"添加"普通物品；丹药和普通物品可以改数量
        // =========================================================================
        private const int MaxNewStacksPerAdd = 200;
        private const int MaxIntimacy = 500;   // 游戏里满好感是 500（存档里所有 NPC 好感都不超过 500）

        private void BuildBagTab(TabPage tab)
        {
            // 用 Dock 布局：创建时面板尺寸还是默认的小尺寸，用绝对坐标会错位
            var split = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel1 };
            Shown += (s, e) => { try { split.SplitterDistance = 560; } catch { } };
            tab.Enter += (s, e) => { try { if (split.SplitterDistance < 400) split.SplitterDistance = 560; } catch { } };

            // ---- 左侧：当前背包 ----
            var pnlLeft = split.Panel1;
            pnlLeft.Padding = new Padding(8);
            var pnlLeftTop = new Panel { Dock = DockStyle.Top, Height = 30 };
            lblBagSummary = new Label { Text = "当前背包：未加载存档", Location = new Point(2, 6), AutoSize = true, Font = new Font(Font, FontStyle.Bold) };
            pnlLeftTop.Controls.Add(lblBagSummary);

            lvBag = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = false
            };
            lvBag.Columns.Add("名称", 124);
            lvBag.Columns.Add("阶数", 44);
            lvBag.Columns.Add("境界", 48);
            lvBag.Columns.Add("品级", 48);
            lvBag.Columns.Add("类型", 68);
            lvBag.Columns.Add("数量", 66);
            lvBag.Columns.Add("每格上限", 64);
            lvBag.Columns.Add("ID", 68);
            lvBag.Columns.Add("格式", 50);
            lvBag.SelectedIndexChanged += (s, e) =>
            {
                if (lvBag.SelectedItems.Count == 0) return;
                var tag = (long[])lvBag.SelectedItems[0].Tag;
                numBagCount.Maximum = Math.Max(1, tag[2]);
                numBagCount.Value = Math.Max(1, Math.Min(tag[2], tag[1]));
            };

            var pnlLeftBottom = new Panel { Dock = DockStyle.Bottom, Height = 84 };
            var lblCnt = new Label { Text = "选中这一格的新数量：", Location = new Point(2, 16), AutoSize = true };
            numBagCount = new NumericUpDown { Minimum = 1, Maximum = 999999999, Value = 1, Width = 130, ThousandsSeparator = true, Location = new Point(150, 12) };
            var btnSetCount = new Button
            {
                Text = "修改数量并写入存档",
                Size = new Size(180, 30),
                Location = new Point(290, 9),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnSetCount.Click += (s, e) => SetSelectedBagStackCount();
            var btnDelete = new Button { Text = "🗑 删除选中的这一格", Location = new Point(290, 46), Size = new Size(180, 30) };
            btnDelete.Click += (s, e) => DeleteSelectedBagStack();
            pnlLeftBottom.Controls.AddRange(new Control[] { lblCnt, numBagCount, btnSetCount, btnDelete });

            // 先加 Fill，再加 Top/Bottom（WinForms 按反序停靠）
            pnlLeft.Controls.Add(lvBag);
            pnlLeft.Controls.Add(pnlLeftBottom);
            pnlLeft.Controls.Add(pnlLeftTop);

            // ---- 右侧：添加物品 ----
            var pnlRight = split.Panel2;
            pnlRight.Padding = new Padding(8);
            var pnlRightTop = new Panel { Dock = DockStyle.Top, Height = 66 };
            var lblAddTitle = new Label { Text = "添加物品到背包", Location = new Point(2, 4), AutoSize = true, Font = new Font(Font.FontFamily, 11f, FontStyle.Bold), ForeColor = Color.FromArgb(25, 65, 120) };

            var lblSearch = new Label { Text = "搜索名称/ID：", Location = new Point(2, 38), AutoSize = true };
            txtSearchItem = new TextBox { Location = new Point(95, 34), Width = 170 };
            txtSearchItem.TextChanged += (s, e) => RefreshAddItemList();

            var lblBagPage = new Label { Text = "分类：", Location = new Point(280, 38), AutoSize = true };
            cmbItemBag = new ComboBox { Location = new Point(325, 34), Width = 150, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbItemBag.Items.Add("全部");
            foreach (var tn in GameDatabase.ItemList.Where(x => x.Addable > 0).Select(x => x.TypeName).Distinct().OrderBy(x => x))
                cmbItemBag.Items.Add(tn);
            cmbItemBag.SelectedIndex = 0;
            cmbItemBag.SelectedIndexChanged += (s, e) => RefreshAddItemList();

            chkShowUnverified = new CheckBox { Text = "显示未验证的物品", Location = new Point(490, 36), AutoSize = true };
            chkShowUnverified.CheckedChanged += (s, e) => RefreshAddItemList();
            pnlRightTop.Controls.AddRange(new Control[] { lblAddTitle, lblSearch, txtSearchItem, lblBagPage, cmbItemBag, chkShowUnverified });

            lvAddItems = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = false
            };
            lvAddItems.Columns.Add("名称", 140);
            lvAddItems.Columns.Add("阶数", 44);
            lvAddItems.Columns.Add("境界", 48);
            lvAddItems.Columns.Add("ID", 60);
            lvAddItems.Columns.Add("类型", 84);
            lvAddItems.Columns.Add("品质", 50);
            lvAddItems.Columns.Add("每格上限", 70);
            lvAddItems.Columns.Add("状态", 70);
            lvAddItems.SelectedIndexChanged += (s, e) =>
            {
                var it = GetSelectedAddItem();
                string extra = "";
                if (it != null)
                {
                    if (it.Addable == 2) extra = "\r\n⚠ 未验证：这一类物品在你的存档里没出现过，添加后游戏能否正常识别无法保证。";
                    else if (it.Addable == 3) extra = "\r\n任务物品：凭空加出来可能让相关任务提前满足条件或出现异常。";
                    else if (it.Format == 2) extra = "\r\n会以【未炼制】的法宝加入，没有词条。";
                    else if (it.Format == 4) extra = "\r\n会以【未鉴定】的璞石加入。";
                    else if (it.Format == 5) extra = "\r\n功法/心法书，加入后在背包里使用即可学习。";
                }
                lblItemDesc.Text = it == null ? "" : string.Format("{0}：{1}{2}", it.Name, it.Desc, extra);
                cmbPillGrade.Visible = lblPillGrade.Visible = it != null && it.Format == 3;
            };

            var pnlRightBottom = new Panel { Dock = DockStyle.Bottom, Height = 172 };
            lblItemDesc = new Label
            {
                Location = new Point(2, 6),
                Size = new Size(640, 50),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                ForeColor = Color.FromArgb(45, 75, 110)
            };

            var lblAddCnt = new Label { Text = "添加数量：", AutoSize = true, Location = new Point(2, 70) };
            numAddCount = new NumericUpDown { Minimum = 1, Maximum = 999999999, Value = 1, Width = 130, ThousandsSeparator = true, Location = new Point(80, 66) };

            var btnAdd = new Button
            {
                Text = "添加到背包并写入存档",
                Size = new Size(200, 32),
                Location = new Point(222, 62),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font(Font, FontStyle.Bold)
            };
            btnAdd.Click += (s, e) =>
            {
                var it = GetSelectedAddItem();
                if (it == null) { MessageBox.Show(this, "请先在列表里选一个物品。", "提示"); return; }
                AddItemAndWrite(it, (long)numAddCount.Value);
            };

            var btnStone1 = new Button { Text = "灵石 +10万", Size = new Size(92, 32), Location = new Point(428, 62) };
            btnStone1.Click += (s, e) => AddItemAndWrite(GameDatabase.Items[50000], 100000);
            var btnStone2 = new Button { Text = "灵石 +100万", Size = new Size(98, 32), Location = new Point(524, 62) };
            btnStone2.Click += (s, e) => AddItemAndWrite(GameDatabase.Items[50000], 1000000);

            var lblNote = new Label
            {
                Text = "说明：法宝、丹药、功法/心法、璞石、任务物品带有额外数据，不能凭空添加（丹药可以在左边改数量）。",
                AutoSize = true,
                Location = new Point(2, 134),
                ForeColor = Color.FromArgb(120, 90, 40)
            };
            lblPillGrade = new Label { Text = "丹药品级：", AutoSize = true, Location = new Point(2, 106), Visible = false };
            cmbPillGrade = new ComboBox { Location = new Point(80, 102), Width = 80, DropDownStyle = ComboBoxStyle.DropDownList, Visible = false };
            // 游戏现在的丹药品级叫法：存档 grade 1/2/3 = 玄阶 / 地阶 / 天阶（以前叫凡品 / 仙品 / 神品）。
            // 神阶 = 4（游戏代码 PillGrade：Failed 0 / Xuan 1 / Di 2 / Tian 3 / God 4）；游戏里要林砚泉的天赋「凝结神丹」才能炼出来
            cmbPillGrade.Items.AddRange(new object[] { "玄阶", "地阶", "天阶", "神阶" });
            cmbPillGrade.SelectedIndex = 0;
            lblNote.Text = "说明：已炼制的法宝（带词条）、本命法宝、虚拟物品、机关道具，以及没有学习效果的功法/没有丹方的丹药不能添加。";
            pnlRightBottom.Controls.AddRange(new Control[] { lblItemDesc, lblAddCnt, numAddCount, btnAdd, btnStone1, btnStone2, lblPillGrade, cmbPillGrade, lblNote });

            pnlRight.Controls.Add(lvAddItems);
            pnlRight.Controls.Add(pnlRightBottom);
            pnlRight.Controls.Add(pnlRightTop);

            tab.Controls.Add(split);
            RefreshAddItemList();
        }

        private ItemInfo GetSelectedAddItem()
        {
            if (lvAddItems.SelectedItems.Count == 0) return null;
            ItemInfo it;
            return GameDatabase.Items.TryGetValue((int)lvAddItems.SelectedItems[0].Tag, out it) ? it : null;
        }

        private void RefreshAddItemList()
        {
            if (lvAddItems == null) return;
            string kw = (txtSearchItem.Text ?? "").Trim();
            string cat = cmbItemBag.SelectedIndex > 0 ? (string)cmbItemBag.SelectedItem : null;
            bool showUnverified = chkShowUnverified.Checked;

            lvAddItems.BeginUpdate();
            lvAddItems.Items.Clear();
            foreach (var it in GameDatabase.ItemList)
            {
                if (it.Addable == 0) continue;
                if (it.Addable == 2 && !showUnverified) continue;
                if (cat != null && it.TypeName != cat) continue;
                if (kw.Length > 0 && it.Name.IndexOf(kw, StringComparison.OrdinalIgnoreCase) < 0 && !it.Id.ToString().Contains(kw)) continue;

                var lvi = new ListViewItem(it.Name) { Tag = it.Id };
                lvi.SubItems.Add(it.TierText);
                lvi.SubItems.Add(it.RealmText);
                lvi.SubItems.Add(it.Id.ToString());
                lvi.SubItems.Add(it.TypeName);
                lvi.SubItems.Add(it.QualityText);
                lvi.SubItems.Add(it.MaxPerGrid >= 999999999 ? "无上限" : it.MaxPerGrid.ToString());
                lvi.SubItems.Add(it.StatusText);
                if (it.Addable == 2) lvi.ForeColor = Color.FromArgb(170, 90, 20);
                else if (it.Addable == 3) lvi.ForeColor = Color.FromArgb(120, 70, 150);
                lvAddItems.Items.Add(lvi);
            }
            lvAddItems.EndUpdate();
        }

        private MsgPackNode GetBagNode()
        {
            var pm = GetPlayerModelNode();
            if (pm == null || pm.Kind != MsgPackKind.Map) return null;
            var bag = pm.GetMapValue("bag");
            return (bag != null && bag.Kind == MsgPackKind.Map) ? bag : null;
        }

        private MsgPackNode GetBagItemsNode()
        {
            var bag = GetBagNode();
            if (bag == null) return null;
            var items = bag.GetMapValue("items");
            return (items != null && items.Kind == MsgPackKind.Array && items.ArrayItems != null) ? items : null;
        }

        private static string FormatKindText(long k)
        {
            switch (k)
            {
                case 0: return "普通";
                case 2: return "法宝";
                case 3: return "丹药";
                case 4: return "璞石";
                case 5: return "功法";
                default: return "其他" + k;
            }
        }

        // 这一格自己的品级：丹药 grade 1–4 = 玄 / 地 / 天 / 神阶；炼制过的法宝 alchemy_tier_id = 凡 / 玄 / 地 / 天阶（两套编号不一样）
        private static string BagGradeText(long kind, MsgPackNode m)
        {
            if (kind == 3)
            {
                int g = m.GetMapValue("grade") != null ? m.GetMapValue("grade").AsInt32(0) : 0;
                return g > 0 && g < GradeNames.Length ? GradeNames[g] : "—";
            }
            if (kind == 2)
            {
                int t = m.GetMapValue("alchemy_tier_id") != null ? m.GetMapValue("alchemy_tier_id").AsInt32(0) : 0;
                string n;
                return MiscDatabase.ArtifactTiers.TryGetValue(t, out n) ? n : "—";
            }
            return "—";
        }

        private void RefreshBagListView()
        {
            if (lvBag == null) return;
            lvBag.BeginUpdate();
            lvBag.Items.Clear();
            var items = GetBagItemsNode();
            int stacks = 0;
            long stones = 0;
            if (items != null)
            {
                foreach (var cell in items.ArrayItems)
                {
                    if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                    var m = cell.ArrayItems[1];
                    if (m.Kind != MsgPackKind.Map) continue;
                    long kind = cell.ArrayItems[0].AsInt64(-1);
                    int iid = m.GetMapValue("item_id") != null ? m.GetMapValue("item_id").AsInt32(0) : 0;
                    long cnt = m.GetMapValue("count") != null ? m.GetMapValue("count").AsInt64(0) : 0;
                    long uid = m.GetMapValue("uid") != null ? m.GetMapValue("uid").AsInt64(-1) : -1;
                    ItemInfo info;
                    GameDatabase.Items.TryGetValue(iid, out info);
                    long maxPer = info != null ? info.MaxPerGrid : 999;
                    if (iid == 50000) stones += cnt;

                    var lvi = new ListViewItem(info != null ? info.Name : ("未知物品")) { Tag = new long[] { uid, cnt, maxPer, kind } };
                    lvi.SubItems.Add(info != null ? info.TierText : "?");
                    lvi.SubItems.Add(info != null ? info.RealmText : "?");
                    lvi.SubItems.Add(BagGradeText(kind, m));
                    lvi.SubItems.Add(info != null ? info.TypeName : "?");
                    lvi.SubItems.Add(cnt.ToString("N0"));
                    lvi.SubItems.Add(maxPer >= 999999999 ? "无上限" : maxPer.ToString());
                    lvi.SubItems.Add(iid.ToString());
                    lvi.SubItems.Add(FormatKindText(kind));
                    if (kind != 0 && kind != 3) lvi.ForeColor = Color.Gray;
                    lvBag.Items.Add(lvi);
                    stacks++;
                }
            }
            lvBag.EndUpdate();
            lblBagSummary.Text = items == null ? "当前背包：未找到背包数据" : string.Format("当前背包：{0} 格物品    灵石：{1:N0}", stacks, stones);
            RefreshSpecialPills();   // 列表里有背包数量
        }

        private MsgPackNode FindBagStackByUid(long uid)
        {
            var items = GetBagItemsNode();
            if (items == null) return null;
            foreach (var cell in items.ArrayItems)
            {
                if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                var m = cell.ArrayItems[1];
                var u = m.Kind == MsgPackKind.Map ? m.GetMapValue("uid") : null;
                if (u != null && u.AsInt64(-1) == uid) return cell;
            }
            return null;
        }

        private void SetSelectedBagStackCount()
        {
            if (currentSlot == null || lvBag.SelectedItems.Count == 0)
            {
                MessageBox.Show(this, "请先在左边背包列表里选一格物品。", "提示");
                return;
            }
            var tag = (long[])lvBag.SelectedItems[0].Tag;
            long uid = tag[0], kind = tag[3];
            if (kind != 0 && kind != 3)
            {
                MessageBox.Show(this, "法宝、功法、璞石这类物品每一件都是独立的，不能改数量。", "提示");
                return;
            }
            long newCount = (long)numBagCount.Value;

            ReloadIfDiskChanged();
            var cell = FindBagStackByUid(uid);
            if (cell == null)
            {
                MessageBox.Show(this, "在最新的存档里找不到这一格物品了（可能游戏刚改过背包）。请刷新后再试。", "提示");
                RefreshBagListView();
                return;
            }
            var m = cell.ArrayItems[1];
            var cntNode = m.GetMapValue("count");
            if (cntNode != null) cntNode.SetIntValue(newCount);
            else m.SetMapValue("count", MsgPackNode.CreateInt(newCount));

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshBagListView();
            lblStatus.Text = string.Format("✅ 已把这一格的数量改为 {0:N0}，并写入 [{1}]。", newCount, currentSlot.SlotName);
        }

        // 结丹期版本（内容版本 7）起，游戏给背包里每一格都写一个 npc_craft（目前都是 nil）。
        // 跟着存档走：这个存档的背包里已经有这个字段，新加的格子才补上；旧版本存档不加
        private static bool BagUsesNpcCraft(MsgPackNode items)
        {
            if (items == null || items.ArrayItems == null) return false;
            foreach (var cell in items.ArrayItems)
            {
                if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                var m = cell.ArrayItems[1];
                if (m.Kind == MsgPackKind.Map && m.MapEntries != null && m.MapEntries.Any(kv => kv.Key.Kind == MsgPackKind.String && kv.Key.StrVal == "npc_craft"))
                    return true;
            }
            return false;
        }

        // npc_craft 的位置跟游戏一致：功法/心法书（格式 5）排在最前面，其他格式排在专属字段之后、item_id 之前
        private static void AddFormatFieldsWithNpcCraft(MsgPackNode m, ItemInfo info, int pillGrade, bool useNpcCraft)
        {
            if (useNpcCraft && info.Format == 5) m.SetMapValue("npc_craft", CreateNil());
            AddFormatSpecificFields(m, info, pillGrade);
            if (useNpcCraft && info.Format != 5) m.SetMapValue("npc_craft", CreateNil());
        }

        // 各种存档格式的专属字段（顺序与游戏存档一致，已用真实样本核对）
        private static void AddFormatSpecificFields(MsgPackNode m, ItemInfo info, int pillGrade)
        {
            var p = info.Params ?? "";
            switch (info.Format)
            {
                case 2: // 法宝（未炼制）
                    m.SetMapValue("skill_type", MsgPackNode.CreateInt(0));
                    m.SetMapValue("skill_id", MsgPackNode.CreateInt(0));
                    m.SetMapValue("effects", MsgPackNode.CreateArray());
                    m.SetMapValue("alchemy_crafted", MsgPackNode.CreateBool(false));
                    m.SetMapValue("alchemy_proto_item_id", MsgPackNode.CreateInt(0));
                    m.SetMapValue("alchemy_tier_id", MsgPackNode.CreateInt(0));
                    m.SetMapValue("alchemy_score", MsgPackNode.CreateInt(0));
                    m.SetMapValue("alchemy_attrs", MsgPackNode.CreateArray());
                    m.SetMapValue("alchemy_affixes", MsgPackNode.CreateArray());
                    m.SetMapValue("pending_alchemy_affixes", MsgPackNode.CreateArray());
                    break;
                case 3: // 丹药："配方ID|scope|g1效果|g1时长|g2效果|g2时长|g3效果|g3时长"
                    {
                        var f = p.Split('|');
                        int g = Math.Max(1, Math.Min(4, pillGrade));
                        // 神阶没有单独的效果配置：存天阶那组效果，×1.25 由游戏使用时按品级自己加（PillGradeEffectResolver.ApplyGradeBonus），这里不重复乘
                        int src = Math.Min(3, g);
                        string effects = f.Length > 2 * src ? f[2 * src] : "";
                        long duration = f.Length > 2 * src + 1 ? long.Parse(f[2 * src + 1]) : 0;
                        var effList = new List<MsgPackNode>();
                        foreach (var e in effects.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            var kv = e.Split(':');
                            var vals = new List<MsgPackNode>();
                            if (kv.Length > 1)
                                foreach (var v in kv[1].Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                                    vals.Add(MsgPackNode.CreateInt(long.Parse(v)));
                            effList.Add(MsgPackNode.CreateArray(new List<MsgPackNode> { MsgPackNode.CreateInt(long.Parse(kv[0])), MsgPackNode.CreateArray(vals) }));
                        }
                        m.SetMapValue("recipe_id", MsgPackNode.CreateInt(long.Parse(f[0])));
                        m.SetMapValue("grade", MsgPackNode.CreateInt(g));
                        m.SetMapValue("scope", MsgPackNode.CreateInt(long.Parse(f[1])));
                        m.SetMapValue("main_effects", MsgPackNode.CreateArray(effList));
                        m.SetMapValue("main_duration", MsgPackNode.CreateInt(duration));
                        m.SetMapValue("sub_effects", MsgPackNode.CreateArray());
                        m.SetMapValue("toxin_value", MsgPackNode.CreateInt(0));
                        m.SetMapValue("herb_composition", MsgPackNode.CreateArray());
                        break;
                    }
                case 4: // 璞石（未鉴定）
                    m.SetMapValue("stone_instance_id", MsgPackNode.CreateInt(0));
                    break;
                case 5: // 功法/心法书："类型,目标ID,等级,阶"
                    {
                        var f = p.Split(',');
                        m.SetMapValue("learn_target_type", MsgPackNode.CreateInt(long.Parse(f[0])));
                        m.SetMapValue("learn_target_id", MsgPackNode.CreateInt(long.Parse(f[1])));
                        m.SetMapValue("learn_target_level", MsgPackNode.CreateInt(long.Parse(f[2])));
                        m.SetMapValue("learn_target_skill_tier", MsgPackNode.CreateInt(long.Parse(f[3])));
                        m.SetMapValue("comprehend_value", MsgPackNode.CreateInt(0));
                        break;
                    }
            }
        }

        // 按游戏的堆叠规则添加：先补满已有的同种物品格子，再开新格子，每格不超过上限
        private void AddItemAndWrite(ItemInfo info, long amount)
        {
            if (currentSlot == null || info == null || amount <= 0) return;
            if (info.Addable == 0)
            {
                MessageBox.Show(this, "这种物品带有额外数据，不能凭空添加。", "提示");
                return;
            }
            if (info.Addable == 2 && MessageBox.Show(this,
                    string.Format("【{0}】这一类物品在你的存档里从没出现过，无法确认游戏用什么格式保存它。\n添加后可能显示异常或无法使用（写入前会自动备份，可以还原）。\n\n确定要添加吗？", info.Name),
                    "未验证的物品", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
            if (info.Addable == 3 && MessageBox.Show(this,
                    string.Format("【{0}】是任务物品。凭空加出来，相关任务可能提前满足条件、跳过剧情或出现异常。\n（写入前会自动备份，可以还原）\n\n确定要添加吗？", info.Name),
                    "任务物品", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
            int pillGrade = cmbPillGrade != null && cmbPillGrade.SelectedIndex >= 0 ? cmbPillGrade.SelectedIndex + 1 : 1;

            long newStacksNeeded = 0;
            ReloadIfDiskChanged();
            var bag = GetBagNode();
            var items = GetBagItemsNode();
            if (bag == null || items == null)
            {
                MessageBox.Show(this, "存档里没找到背包数据。", "错误");
                return;
            }

            long remaining = amount;
            // 法宝/璞石/功法书在游戏里每件都是独立一格（数量 1）
            bool oneEach = info.Format == 2 || info.Format == 4 || info.Format == 5;
            long max = oneEach ? 1 : info.MaxPerGrid;

            // 1) 补满已有格子（只补普通格式的同种物品）
            foreach (var cell in items.ArrayItems)
            {
                if (remaining <= 0) break;
                if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                if (cell.ArrayItems[0].AsInt64(-1) != 0) continue;
                var m = cell.ArrayItems[1];
                if (m.Kind != MsgPackKind.Map) continue;
                var idNode = m.GetMapValue("item_id");
                var cntNode = m.GetMapValue("count");
                if (idNode == null || cntNode == null || idNode.AsInt32(0) != info.Id) continue;
                long cur = cntNode.AsInt64(0);
                if (cur >= max) continue;
                long add = Math.Min(max - cur, remaining);
                cntNode.SetIntValue(cur + add);
                remaining -= add;
            }

            // 2) 开新格子
            if (remaining > 0)
            {
                newStacksNeeded = (remaining + max - 1) / max;
                if (newStacksNeeded > MaxNewStacksPerAdd)
                {
                    MessageBox.Show(this, string.Format("这个物品每格最多 {0} 个，要添加这么多需要新开 {1} 格，太多了。\n一次最多新开 {2} 格，请减少数量。",
                        max, newStacksNeeded, MaxNewStacksPerAdd), "数量太多");
                    ReloadCurrentSlotFromDisk();
                    RefreshBagListView();
                    return;
                }

                var nextUidNode = bag.GetMapValue("next_uid");
                long nextUid = nextUidNode != null ? nextUidNode.AsInt64(0) : 0;
                // 保险：next_uid 至少要比现有最大 uid 大
                foreach (var cell in items.ArrayItems)
                {
                    if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                    var u = cell.ArrayItems[1].Kind == MsgPackKind.Map ? cell.ArrayItems[1].GetMapValue("uid") : null;
                    if (u != null && u.AsInt64(0) >= nextUid) nextUid = u.AsInt64(0) + 1;
                }

                long nowMs = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
                bool useNpcCraft = BagUsesNpcCraft(items);
                while (remaining > 0)
                {
                    long c = Math.Min(max, remaining);
                    var m = MsgPackNode.CreateMap();
                    AddFormatFieldsWithNpcCraft(m, info, pillGrade, useNpcCraft);
                    m.SetMapValue("item_id", MsgPackNode.CreateInt(info.Id));
                    m.SetMapValue("count", MsgPackNode.CreateInt(c));
                    m.SetMapValue("is_new", MsgPackNode.CreateBool(true));
                    m.SetMapValue("is_equipped", MsgPackNode.CreateBool(false));
                    m.SetMapValue("timestamp_get", MsgPackNode.CreateInt(nowMs));
                    m.SetMapValue("uid", MsgPackNode.CreateInt(nextUid));
                    var cell = MsgPackNode.CreateArray(new List<MsgPackNode> { MsgPackNode.CreateInt(info.Format), m });
                    cell.Parent = items;
                    items.ArrayItems.Add(cell);
                    nextUid++;
                    remaining -= c;
                }
                items.MarkModified();

                if (nextUidNode != null) nextUidNode.SetIntValue(nextUid);
                else bag.SetMapValue("next_uid", MsgPackNode.CreateInt(nextUid));
            }

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshBagListView();
            lblStatus.Text = string.Format("✅ 已添加【{0}】×{1:N0}（新开 {2} 格），并写入 [{3}]。", info.Name, amount, newStacksNeeded, currentSlot.SlotName);
        }

        // =========================================================================
        // 8.4 天赋图鉴：全部 NPC 天赋（tbnpctalent）、在哪个随机池、存档里谁带着
        //   「世界上限」= tbnpctalent.max_npc_count：随机生成时全世界最多几名 NPC 会抽到
        //   （游戏 NpcTalentGeneration.CanCommitOccurrences 拿它和已生成的人数比），不是同道叠加上限。
        //   同名天赋几名同道同时带着是否叠加，没有从游戏里确认，以游戏同道页「已获得天赋效果」为准。
        // =========================================================================
        private TabPage talentDexPage;
        private ListView lvTalentDex, lvTalentHolders;
        private TextBox txtTalentSearch, txtTalentInfo;
        private ComboBox cmbTalentPool, cmbTalentQuality, cmbTalentCat;
        private CheckBox chkTalentAllyOnly, chkTalentHidePreview;
        private Label lblTalentAllySummary, lblTalentTitle, lblTalentCount;
        private int selectedDexTalent;
        private readonly Dictionary<int, List<TalentHolder>> talentHolders = new Dictionary<int, List<TalentHolder>>();

        private class TalentHolder { public int NpcId; public int TalentId; public int SlotId; public bool Unlocked; public bool Ally; public bool Spouse; public bool Dead; public bool Fixed; }

        // 同名同效果的天赋在游戏里有好几个版本（例如【礼出物留】105021 是筑基期天赋池的，108004 是结丹期的，
        // 效果编号相同、世界上限各 1 人），图鉴里合并成一行显示。未实装的「？？？」不合并。
        private static Dictionary<int, List<TalentInfo>> talentGroupCache;
        private static List<TalentInfo> TalentGroupOf(int tid)
        {
            if (talentGroupCache == null)
            {
                talentGroupCache = new Dictionary<int, List<TalentInfo>>();
                foreach (var g in GameDatabase.TalentList.GroupBy(t => t.PreviewOnly ? "#" + t.Id : t.Name + "\u0001" + t.Desc))
                {
                    var l = g.OrderBy(t => t.RealmId).ThenBy(t => t.Id).ToList();
                    foreach (var t in l) talentGroupCache[t.Id] = l;
                }
            }
            List<TalentInfo> r;
            if (talentGroupCache.TryGetValue(tid, out r)) return r;
            TalentInfo one;
            return GameDatabase.Talents.TryGetValue(tid, out one) ? new List<TalentInfo> { one } : new List<TalentInfo>();
        }
        private static int TalentGroupKey(int tid) { var g = TalentGroupOf(tid); return g.Count > 0 ? g[0].Id : tid; }

        private static Color TalentQualityColor(int q)
        {
            switch (q)
            {
                case 5: return Color.FromArgb(190, 40, 40);
                case 4: return Color.FromArgb(170, 115, 0);
                case 3: return Color.FromArgb(125, 60, 170);
                case 2: return Color.FromArgb(35, 90, 170);
                default: return Color.FromArgb(40, 125, 60);
            }
        }

        private void BuildTalentDexTab(TabPage tab)
        {
            talentDexPage = tab;
            var split = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel2 };
            Action fit = () => { try { if (split.Width > 900) split.SplitterDistance = split.Width - 440; } catch { } };
            Shown += (s, e) => fit();
            tab.Enter += (s, e) => { fit(); RefreshTalentDex(); };

            // ---- 左：筛选 + 列表 ----
            var pnlLeft = split.Panel1;
            pnlLeft.Padding = new Padding(8);
            var pnlFilter = new Panel { Dock = DockStyle.Top, Height = 66 };
            pnlFilter.Controls.Add(new Label { Text = "搜索：", Location = new Point(0, 7), AutoSize = true });
            txtTalentSearch = new TextBox { Location = new Point(44, 3), Width = 170 };
            cmbTalentPool = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(224, 3), Width = 110 };
            cmbTalentPool.Items.AddRange(new object[] { "全部来源", "1 号池", "2 号池", "3 号池", "固定天赋" });
            cmbTalentQuality = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(342, 3), Width = 110 };
            cmbTalentQuality.Items.AddRange(new object[] { "全部品质", "仙品·红", "极品·金", "上品·紫", "良品·蓝", "凡品·绿" });
            cmbTalentCat = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(460, 3), Width = 110 };
            cmbTalentCat.Items.AddRange(new object[] { "全部类别", "战斗", "修炼", "游历/采集", "丹器/经商", "社交/同道", "性格/固有" });
            foreach (var c in new[] { cmbTalentPool, cmbTalentQuality, cmbTalentCat }) c.SelectedIndex = 0;
            chkTalentAllyOnly = new CheckBox { Text = "只看同道身上有的", Location = new Point(0, 38), AutoSize = true };
            chkTalentHidePreview = new CheckBox { Text = "隐藏未实装的", Location = new Point(150, 38), AutoSize = true, Checked = true };
            lblTalentCount = new Label { Location = new Point(270, 40), AutoSize = true, ForeColor = Color.FromArgb(90, 90, 90) };
            pnlFilter.Controls.AddRange(new Control[] { txtTalentSearch, cmbTalentPool, cmbTalentQuality, cmbTalentCat, chkTalentAllyOnly, chkTalentHidePreview, lblTalentCount });
            EventHandler refill = (s, e) => FillTalentDexList();
            txtTalentSearch.TextChanged += refill;
            cmbTalentPool.SelectedIndexChanged += refill;
            cmbTalentQuality.SelectedIndexChanged += refill;
            cmbTalentCat.SelectedIndexChanged += refill;
            chkTalentAllyOnly.CheckedChanged += refill;
            chkTalentHidePreview.CheckedChanged += refill;

            lblTalentAllySummary = new Label { Dock = DockStyle.Top, Height = 74, ForeColor = Color.FromArgb(45, 75, 110), Padding = new Padding(0, 4, 0, 0) };
            lvTalentDex = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            foreach (var c in new[] { new { t = "天赋", w = 104 }, new { t = "品质", w = 66 }, new { t = "类别", w = 76 }, new { t = "来源", w = 66 }, new { t = "世界上限", w = 64 }, new { t = "同道里", w = 56 }, new { t = "存档里", w = 54 }, new { t = "效果", w = 620 } })
                lvTalentDex.Columns.Add(c.t, c.w);
            lvTalentDex.SelectedIndexChanged += (s, e) => { if (lvTalentDex.SelectedItems.Count > 0) ShowTalentDetail((int)lvTalentDex.SelectedItems[0].Tag); };
            pnlLeft.Controls.Add(lvTalentDex);
            pnlLeft.Controls.Add(lblTalentAllySummary);
            pnlLeft.Controls.Add(pnlFilter);

            // ---- 右：详情 + 谁带着 ----
            var pnlRight = split.Panel2;
            pnlRight.Padding = new Padding(10, 8, 8, 8);
            lblTalentTitle = new Label { Dock = DockStyle.Top, Height = 32, Text = "在左边选一个天赋", Font = new Font(Font.FontFamily, 12f, FontStyle.Bold), ForeColor = Color.FromArgb(25, 65, 120) };
            txtTalentInfo = new TextBox { Dock = DockStyle.Top, Height = 260, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.FromArgb(252, 251, 246), Font = new Font("Microsoft YaHei UI", 9.5f) };
            var lblHolders = new Label { Dock = DockStyle.Top, Height = 28, Text = "存档里带着这个天赋的人（双击跳到 NPC 天赋页去改）", Padding = new Padding(0, 8, 0, 0), Font = new Font(Font, FontStyle.Bold) };
            lvTalentHolders = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            foreach (var c in new[] { new { t = "名字", w = 96 }, new { t = "关系", w = 92 }, new { t = "槽位", w = 120 }, new { t = "状态", w = 110 } })
                lvTalentHolders.Columns.Add(c.t, c.w);
            lvTalentHolders.DoubleClick += (s, e) => { if (lvTalentHolders.SelectedItems.Count > 0) JumpToNpcById((int)lvTalentHolders.SelectedItems[0].Tag); };
            pnlRight.Controls.Add(lvTalentHolders);
            pnlRight.Controls.Add(lblHolders);
            pnlRight.Controls.Add(txtTalentInfo);
            pnlRight.Controls.Add(lblTalentTitle);

            tab.Controls.Add(split);
        }

        // 扫一遍存档里所有 NPC 的天赋槽，记下每个天赋谁带着
        private void RefreshTalentDex()
        {
            if (lvTalentDex == null) return;
            talentHolders.Clear();
            var allyNode = GetDaoAllyNode();
            var allies = new HashSet<long>(ReadIdList(allyNode != null ? allyNode.GetMapValue("npc_ids") : null));
            var rel = GetRelationNode();
            var spouses = new HashSet<long>(ReadIdList(rel != null ? rel.GetMapValue("dao_companion_npc_ids") : null));
            var mainNode = rel != null ? rel.GetMapValue("dao_companion_npc_id") : null;
            if (mainNode != null && mainNode.AsInt64(0) > 0) spouses.Add(mainNode.AsInt64(0));
            foreach (var kv in saveNpcMap)
            {
                var tn = kv.Value.GetMapValue("talent") ?? kv.Value.GetMapValue("Talent");
                var slots = tn != null && tn.Kind == MsgPackKind.Map ? (tn.GetMapValue("slots") ?? tn.GetMapValue("Slots")) : null;
                if (slots == null || slots.Kind != MsgPackKind.Array || slots.ArrayItems == null) continue;
                NpcConfigInfo cfg; GameDatabase.Npcs.TryGetValue(kv.Key, out cfg);
                bool dead = GetNpcWorldStatus(kv.Key) == NpcWorldStatusDead;
                foreach (var s in slots.ArrayItems)
                {
                    if (s.Kind != MsgPackKind.Map) continue;
                    var tidN = s.GetMapValue("talent_id") ?? s.GetMapValue("TalentId");
                    int tid = tidN != null ? tidN.AsInt32(0) : 0;
                    if (tid <= 0) continue;
                    var sidN = s.GetMapValue("slot_id") ?? s.GetMapValue("SlotId");
                    var unlN = s.GetMapValue("unlocked") ?? s.GetMapValue("IsUnlocked");
                    int sid = sidN != null ? sidN.AsInt32(0) : 0;
                    var h = new TalentHolder
                    {
                        NpcId = kv.Key, TalentId = tid, SlotId = sid, Unlocked = unlN != null && unlN.AsBool(false), Ally = allies.Contains(kv.Key), Spouse = spouses.Contains(kv.Key), Dead = dead,
                        Fixed = cfg != null && cfg.Slots.Any(x => x.SlotId == sid && x.FixedTalentId > 0 && x.FixedTalentId == tid)
                    };
                    List<TalentHolder> l;
                    if (!talentHolders.TryGetValue(tid, out l)) talentHolders[tid] = l = new List<TalentHolder>();
                    l.Add(h);
                }
            }

            // 同道汇总：生效 = 同道 + 槽位已解锁 + 人还活着
            var active = talentHolders.SelectMany(kv => kv.Value.Where(h => h.Ally && h.Unlocked && !h.Dead).Select(h => new { Tid = TalentGroupKey(kv.Key), h.NpcId })).ToList();
            var dup = active.GroupBy(x => x.Tid).Where(g => g.Count() > 1).OrderByDescending(g => g.Count())
                .Select(g => string.Format("{0}×{1}（{2}）", TalentNameOf(g.Key), g.Count(), string.Join("、", g.Select(x => NpcName(x.NpcId))))).ToList();
            int lockedN = talentHolders.Sum(kv => kv.Value.Count(h => h.Ally && !h.Unlocked));
            if (currentSlot == null) lblTalentAllySummary.Text = "还没读存档：下面只显示游戏里全部的天赋。";
            else
                lblTalentAllySummary.Text = string.Format("当前同道 {0} 人，身上生效的天赋 {1} 个、{2} 种{3}。{4}",
                    allies.Count, active.Count, active.Select(x => x.Tid).Distinct().Count(), lockedN > 0 ? string.Format("（另有 {0} 个槽位没解锁，不生效）", lockedN) : "",
                    dup.Count > 0 ? "重复的：" + string.Join("；", dup) + "（同名天赋是否叠加以游戏「已获得天赋效果」为准）" : "没有重复的天赋。");
            FillTalentDexList();
            ShowTalentDetail(selectedDexTalent);
        }

        private static string TalentNameOf(int id) { TalentInfo t; return GameDatabase.Talents.TryGetValue(id, out t) ? t.Name : id.ToString(); }

        // 同一天赋所有版本的持有人
        private List<TalentHolder> HoldersOf(int tid)
        {
            var all = new List<TalentHolder>();
            foreach (var t in TalentGroupOf(tid)) { List<TalentHolder> l; if (talentHolders.TryGetValue(t.Id, out l)) all.AddRange(l); }
            return all;
        }

        private void FillTalentDexList()
        {
            if (lvTalentDex == null) return;
            string q = txtTalentSearch.Text.Trim();
            int pool = cmbTalentPool.SelectedIndex, qi = cmbTalentQuality.SelectedIndex, ci = cmbTalentCat.SelectedIndex;
            int keep = selectedDexTalent;
            lvTalentDex.BeginUpdate();
            lvTalentDex.Items.Clear();
            foreach (var t in GameDatabase.TalentList)
            {
                if (chkTalentHidePreview.Checked && t.PreviewOnly) continue;
                var grp = TalentGroupOf(t.Id);
                if (grp.Count > 1 && grp[0].Id != t.Id) continue;   // 同名的其它版本合并在第一行里
                if (pool >= 1 && pool <= 3 && !grp.Any(x => x.PoolId == pool)) continue;
                if (pool == 4 && !grp.Any(x => x.PoolId == 0)) continue;
                if (qi > 0 && t.Quality != 6 - qi) continue;
                if (ci > 0 && t.Category != ci) continue;
                var hs = HoldersOf(t.Id);
                // 搜索也能搜人名：输入「芊儿」列出她身上的天赋
                if (q.Length > 0 && t.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && t.Desc.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && !hs.Any(h => NpcName(h.NpcId).Contains(q))) continue;
                int allyOn = hs.Count(h => h.Ally && h.Unlocked && !h.Dead), allyAll = hs.Count(h => h.Ally);
                if (chkTalentAllyOnly.Checked && allyAll == 0) continue;
                var it = new ListViewItem(t.Name) { Tag = t.Id, ForeColor = TalentQualityColor(t.Quality) };
                it.SubItems.Add(t.QualityText);
                it.SubItems.Add(t.CategoryText);
                it.SubItems.Add(string.Join("/", grp.Select(x => x.PoolId > 0 ? x.PoolId.ToString() : "固定").Distinct()) + (grp.All(x => x.PoolId > 0) ? " 号池" : ""));
                int capSum = grp.All(x => x.PoolId > 0 && x.WorldCap > 0) ? grp.Sum(x => x.WorldCap) : 0;
                it.SubItems.Add(grp.All(x => x.PoolId == 0) ? "—" : capSum > 0 ? capSum + " 人" + (grp.Count > 1 ? string.Format("（{0} 版）", grp.Count) : "") : "不限");
                it.SubItems.Add(allyAll == 0 ? "" : allyOn == allyAll ? allyOn + " 人" : string.Format("{0}（{1}锁）", allyOn, allyAll - allyOn));
                it.SubItems.Add(hs.Count > 0 ? hs.Count + " 人" : "");
                it.SubItems.Add(t.Desc + (t.PreviewOnly ? "　[未实装]" : ""));
                if (allyOn > 1) it.BackColor = Color.FromArgb(255, 240, 220);
                else if (allyOn == 1) it.BackColor = Color.FromArgb(228, 245, 232);
                lvTalentDex.Items.Add(it);
                if (t.Id == TalentGroupKey(keep)) it.Selected = true;
            }
            lvTalentDex.EndUpdate();
            lblTalentCount.Text = string.Format("共 {0} 个　绿底 = 同道身上有　橙底 = 两名以上同道都有", lvTalentDex.Items.Count);
            if (lvTalentDex.SelectedItems.Count > 0) lvTalentDex.SelectedItems[0].EnsureVisible();
        }

        private void ShowTalentDetail(int tid)
        {
            TalentInfo t;
            if (lvTalentHolders == null || !GameDatabase.Talents.TryGetValue(tid, out t)) return;
            selectedDexTalent = tid;
            var grp = TalentGroupOf(tid);
            lblTalentTitle.Text = t.Name;
            lblTalentTitle.ForeColor = TalentQualityColor(t.Quality);
            var sb = new StringBuilder();
            sb.AppendLine(string.Format("{0}　·　{1}　·　ID {2}{3}", t.QualityText, t.CategoryText, string.Join(" / ", grp.Select(x => x.Id)), t.PreviewOnly ? "　·　游戏里还没实装" : ""));
            sb.AppendLine();
            sb.AppendLine("效果：" + t.Desc);
            sb.AppendLine();
            if (grp.Count > 1)
            {
                sb.AppendLine(string.Format("这个天赋在游戏里有 {0} 个版本，效果完全一样，这里合并显示：", grp.Count));
                foreach (var x in grp)
                    sb.AppendLine(string.Format("  · ID {0}：{1}版，{2}{3}", x.Id, RealmNameOf(x.RealmId), x.PoolId > 0 ? x.PoolText + "随机天赋" : "固定天赋",
                        x.PoolId > 0 ? (x.WorldCap > 0 ? string.Format("，世界上限 {0} 人", x.WorldCap) : "，世界上限不限") : ""));
                sb.AppendLine(grp.All(x => x.PoolId == 0)
                    ? "每个版本固定在不同的人身上（见下面），所以存档里会有不止一个人带着它。"
                    : "随机生成时各版本分别计上限，所以全世界带着它的人可能不止一个（用修改器换上的不受限制）。");
                sb.AppendLine("同道里同时有几个时是否叠加，以游戏「已获得天赋效果」为准。");
            }
            else if (t.PoolId > 0)
            {
                sb.AppendLine(string.Format("来源：{0}随机天赋。NPC 的随机槽位如果是 {1} 号池，就有机会抽到；在【NPC 天赋】页可以直接给这种槽位换上。", t.PoolText, t.PoolId));
                sb.AppendLine(t.WorldCap > 0
                    ? string.Format("世界上限：随机生成时全世界最多 {0} 名 NPC 会抽到（用修改器换上的不受这个限制）。", t.WorldCap)
                    : "世界上限：不限，随机生成时谁都可能抽到。");
            }
            else
                sb.AppendLine("来源：固定天赋，不在随机池里，只有下面这些人的固定槽位才有（固定槽位游戏里换不掉）。");
            var grpIds = new HashSet<int>(grp.Select(x => x.Id));
            var fixedCfg = GameDatabase.NpcList.SelectMany(n => n.Slots.Where(s => grpIds.Contains(s.FixedTalentId)).Select(s => new { n, s })).ToList();
            if (fixedCfg.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("游戏设定里固定带这个天赋的人：");
                foreach (var x in fixedCfg.Take(30))
                    sb.AppendLine(string.Format("  · {0}（{1}，第 {2} 槽{3}）", x.n.Name, string.IsNullOrEmpty(x.n.Title) ? "—" : x.n.Title, x.s.SlotId,
                        x.s.RequiredRealmId > 0 ? "，" + RealmNameOf(x.s.RequiredRealmId) + "解锁" : ""));
                if (fixedCfg.Count > 30) sb.AppendLine(string.Format("  ……一共 {0} 人", fixedCfg.Count));
            }
            txtTalentInfo.Text = sb.ToString();

            lvTalentHolders.BeginUpdate();
            lvTalentHolders.Items.Clear();
            foreach (var h in HoldersOf(tid).OrderBy(h => h.Ally ? 0 : h.Spouse ? 1 : 2).ThenBy(h => h.Dead).ThenBy(h => h.NpcId))
            {
                var rels = new List<string>();
                if (h.Ally) rels.Add("同道");
                if (h.Spouse) rels.Add("道侣");
                var it = new ListViewItem(NpcName(h.NpcId)) { Tag = h.NpcId };
                it.SubItems.Add(rels.Count > 0 ? string.Join("·", rels) : "—");
                TalentInfo hv; GameDatabase.Talents.TryGetValue(h.TalentId, out hv);
                it.SubItems.Add(string.Format("{0} 槽·{1}{2}", h.SlotId, h.Fixed ? "固定" : "随机", grp.Count > 1 && hv != null ? "·" + RealmNameOf(hv.RealmId) + "版" : ""));
                it.SubItems.Add(h.Dead ? "已故" : !h.Unlocked ? "槽位未解锁" : h.Ally ? "✔ 生效中" : "已解锁（不是同道）");
                if (h.Dead) it.ForeColor = Color.FromArgb(170, 50, 50);
                else if (h.Ally && h.Unlocked) it.ForeColor = Color.FromArgb(22, 120, 70);
                else if (!h.Unlocked) it.ForeColor = Color.Gray;
                lvTalentHolders.Items.Add(it);
            }
            lvTalentHolders.EndUpdate();
        }

        // =========================================================================
        // 8.5 灵宠图鉴（结丹期版本新增）
        //   数据来自 tbpetbase / tbpetstage（misc_db 的 pet / petstage / petskill 段）。
        //   存档里的灵宠在 playerModel.battle_pets（格式见 GetPetListNode）。这一页显示图鉴、
        //   把结契 / 培养要用的物品补进背包，并能改已结契灵宠的等阶（被动灵技、出战队伍留给游戏里选）。
        // =========================================================================
        private ListView lvPets;
        private Label lblPetTitle;
        private TextBox txtPetInfo;
        private Label lblPetSave;
        private Button btnPetContractItems, btnPetGrowItems;
        private int selectedPetId = 0;
        private HashSet<int> petIdsInSave = new HashSet<int>();
        private Dictionary<int, int> petRanksInSave = new Dictionary<int, int>();   // 已结契灵宠 → 等阶
        private HashSet<int> petTeamInSave = new HashSet<int>();
        private ComboBox cmbPetRank;
        private Button btnPetRank;
        private ComboBox[] cmbPetPassive = new ComboBox[3];   // passives[i]：第 i+1 阶的被动，A 或 B 二选一
        private int[,] petPassiveIds = new int[3, 2];
        private Button btnPetPassive;
        private const int PetMaxOpenRank = 2;   // 化形（第 3 阶）对应元婴，tbconstants.pet 里 PET_NASCENT_SOUL_BREAKTHROUGH_ENABLED = false

        private void BuildPetTab(TabPage tab)
        {
            var split = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel1 };
            Shown += (s, e) => { try { split.SplitterDistance = 470; } catch { } };
            tab.Enter += (s, e) => { try { if (split.SplitterDistance < 300) split.SplitterDistance = 470; } catch { } RefreshPetTab(); };

            var pnlLeft = split.Panel1;
            pnlLeft.Padding = new Padding(8);
            var lblList = new Label { Text = "全部灵宠（" + MiscDatabase.Pets.Count + " 只）", Dock = DockStyle.Top, Height = 26, Font = new Font(Font, FontStyle.Bold) };
            lvPets = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            lvPets.Columns.Add("名字", 82);
            lvPets.Columns.Add("品质", 46);
            lvPets.Columns.Add("种族", 46);
            lvPets.Columns.Add("五行", 40);
            lvPets.Columns.Add("结契信物", 110);
            lvPets.Columns.Add("存档里", 100);
            lvPets.SelectedIndexChanged += (s, e) => { if (lvPets.SelectedItems.Count > 0) SelectPet((int)lvPets.SelectedItems[0].Tag); };
            pnlLeft.Controls.Add(lvPets);
            pnlLeft.Controls.Add(lblList);

            var pnlRight = split.Panel2;
            pnlRight.Padding = new Padding(12);
            lblPetSave = new Label { Dock = DockStyle.Top, Height = 46, ForeColor = Color.FromArgb(45, 75, 110), Text = "" };
            lblPetTitle = new Label { Dock = DockStyle.Top, Height = 32, Text = "请在左边选一只灵宠", Font = new Font(Font.FontFamily, 12f, FontStyle.Bold), ForeColor = Color.FromArgb(25, 65, 120) };
            txtPetInfo = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.FromArgb(252, 251, 246), Font = new Font("Microsoft YaHei UI", 9.5f) };
            var pnlBtns = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 52, Padding = new Padding(0, 8, 0, 0) };
            btnPetContractItems = new Button { Text = "把结契要的信物补齐到背包", Size = new Size(230, 36), BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Enabled = false };
            btnPetGrowItems = new Button { Text = "把培养到化形的材料补齐到背包", Size = new Size(250, 36), BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Enabled = false };
            btnPetContractItems.Click += (s, e) => { var p = MiscDatabase.Pets.FirstOrDefault(x => x.NpcId == selectedPetId); if (p != null) TopUpItemsAndWrite(PetContractNeeds(p), "结契【" + p.Name + "】"); };
            btnPetGrowItems.Click += (s, e) => { var p = MiscDatabase.Pets.FirstOrDefault(x => x.NpcId == selectedPetId); if (p != null) TopUpItemsAndWrite(PetGrowNeeds(p), "把【" + p.Name + "】培养到" + MiscDatabase.PetRankName(PetMaxRank(p))); };
            pnlBtns.Controls.Add(btnPetContractItems);
            pnlBtns.Controls.Add(btnPetGrowItems);
            var pnlRank = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, Padding = new Padding(0, 6, 0, 0) };
            pnlRank.Controls.Add(new Label { Text = "已结契灵宠的等阶：", AutoSize = true, Padding = new Padding(0, 8, 0, 0) });
            cmbPetRank = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 150, Enabled = false };
            btnPetRank = new Button { Text = "写入等阶", Size = new Size(110, 30), BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Enabled = false };
            btnPetRank.Click += (s, e) => SetPetRankAndWrite();
            pnlRank.Controls.Add(cmbPetRank);
            pnlRank.Controls.Add(btnPetRank);
            var pnlPassive = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, Padding = new Padding(0, 6, 0, 0), WrapContents = false };
            pnlPassive.Controls.Add(new Label { Text = "被动灵技：", AutoSize = true, Padding = new Padding(0, 8, 0, 0) });
            for (int i = 0; i < 3; i++)
            {
                cmbPetPassive[i] = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 168, Enabled = false };
                pnlPassive.Controls.Add(cmbPetPassive[i]);
            }
            btnPetPassive = new Button { Text = "写入被动", Size = new Size(100, 30), BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Enabled = false };
            btnPetPassive.Click += (s, e) => SetPetPassivesAndWrite();
            pnlPassive.Controls.Add(btnPetPassive);
            pnlRight.Controls.Add(txtPetInfo);
            pnlRight.Controls.Add(pnlRank);   // 要在 txtPetInfo（Fill）之后加，才会排在按钮上方而不被挡住
            pnlRight.Controls.Add(pnlPassive);
            pnlRight.Controls.Add(pnlBtns);
            pnlRight.Controls.Add(lblPetTitle);
            pnlRight.Controls.Add(lblPetSave);

            tab.Controls.Add(split);
        }

        private static string PetItemName(int id)
        {
            ItemInfo info;
            return GameDatabase.Items.TryGetValue(id, out info) ? info.Name : ("物品" + id);
        }

        private static int PetMaxRank(PetInfo p)
        {
            List<PetStageInfo> st;
            return MiscDatabase.PetStages.TryGetValue(p.NpcId, out st) && st.Count > 0 ? st.Max(x => x.Rank) : p.InitialRank;
        }

        private static List<KeyValuePair<int, long>> PetContractNeeds(PetInfo p)
        {
            var r = new List<KeyValuePair<int, long>>();
            if (p.ContractItemId > 0 && p.ContractItemCount > 0) r.Add(new KeyValuePair<int, long>(p.ContractItemId, p.ContractItemCount));
            return r;
        }

        // 从初始等阶一路突破到最高阶，一共要的培养材料和突破材料
        private static List<KeyValuePair<int, long>> PetGrowNeeds(PetInfo p)
        {
            var sum = new Dictionary<int, long>();
            List<PetStageInfo> st;
            if (MiscDatabase.PetStages.TryGetValue(p.NpcId, out st))
                foreach (var s in st.Where(x => x.Rank > p.InitialRank))
                {
                    if (s.Material > 0 && s.MaterialCount > 0) { long v; sum.TryGetValue(s.Material, out v); sum[s.Material] = v + s.MaterialCount; }
                    if (s.BreakMaterial > 0 && s.BreakCount > 0) { long v; sum.TryGetValue(s.BreakMaterial, out v); sum[s.BreakMaterial] = v + s.BreakCount; }
                }
            return sum.Select(kv => new KeyValuePair<int, long>(kv.Key, kv.Value)).ToList();
        }

        // playerModel.battle_pets = { pets: [{npc, rank, passives[3]}], team: [4 个 npc id，0 = 空位], bonds, newPet }
        //   rank 0 灵窍 … 3 化形；passives[i] 是突破到第 i+1 阶时选的被动灵技（0 = 还没选）
        private MsgPackNode GetPetListNode()
        {
            var pm = GetPlayerModelNode();
            var bp = pm != null ? pm.GetMapValue("battle_pets") : null;
            var pets = bp != null && bp.Kind == MsgPackKind.Map ? bp.GetMapValue("pets") : null;
            return pets != null && pets.Kind == MsgPackKind.Array ? pets : null;
        }

        private MsgPackNode FindPetEntry(int npcId)
        {
            var pets = GetPetListNode();
            if (pets == null) return null;
            foreach (var e in pets.ArrayItems)
                if (e.Kind == MsgPackKind.Map && e.GetMapValue("npc") != null && e.GetMapValue("npc").AsInt64(0) == npcId) return e;
            return null;
        }

        private string ReadPetSaveState()
        {
            petIdsInSave.Clear(); petRanksInSave.Clear(); petTeamInSave.Clear();
            var pm = GetPlayerModelNode();
            if (pm == null || pm.Kind != MsgPackKind.Map) return "";
            var bp = pm.GetMapValue("battle_pets");
            if (bp == null) return "这个存档是结丹期之前的版本，还没有灵宠系统。";
            if (bp.Kind == MsgPackKind.Nil) return "这个存档里还没有结契的灵宠。先在游戏里结契（可以用下面的按钮把信物补进背包），存档后就能在这里改等阶。";
            var pets = GetPetListNode();
            if (pets != null)
            {
                foreach (var e in pets.ArrayItems)
                {
                    if (e.Kind != MsgPackKind.Map || e.GetMapValue("npc") == null) continue;
                    int id = e.GetMapValue("npc").AsInt32(0);
                    petRanksInSave[id] = e.GetMapValue("rank") != null ? e.GetMapValue("rank").AsInt32(0) : 0;
                    petIdsInSave.Add(id);
                }
                var team = bp.GetMapValue("team");
                if (team != null && team.Kind == MsgPackKind.Array) foreach (var x in team.ArrayItems) if (x.AsInt64(0) > 0) petTeamInSave.Add(x.AsInt32(0));
                return string.Format("已结契 {0} 只灵宠，出战 {1} 只（列表里“存档里”一栏）。可以在下面改已结契灵宠的等阶；出战队伍和被动灵技在游戏里调整。", petRanksInSave.Count, petTeamInSave.Count);
            }
            var petIds = new HashSet<int>(MiscDatabase.Pets.Select(x => x.NpcId));
            var stack = new Stack<MsgPackNode>(); stack.Push(bp);
            while (stack.Count > 0)
            {
                var n = stack.Pop();
                if (n == null) continue;
                if (n.Kind == MsgPackKind.Int || n.Kind == MsgPackKind.UInt) { long v = n.AsInt64(0); if (v > 0 && v < int.MaxValue && petIds.Contains((int)v)) petIdsInSave.Add((int)v); }
                if (n.ArrayItems != null) foreach (var c in n.ArrayItems) stack.Push(c);
                if (n.MapEntries != null) foreach (var kv in n.MapEntries) { stack.Push(kv.Key); stack.Push(kv.Value); }
            }
            return string.Format("存档里有灵宠数据，里面出现了 {0} 只灵宠（列表里标“出现”）。灵宠本身暂时只读：格式还没核对，等核对后再加编辑。", petIdsInSave.Count);
        }

        private void RefreshPetTab()
        {
            if (lvPets == null) return;
            lblPetSave.Text = currentSlot == null ? "请先选择存档。" : ReadPetSaveState();
            lvPets.BeginUpdate();
            lvPets.Items.Clear();
            foreach (var p in MiscDatabase.Pets.OrderByDescending(x => x.Quality).ThenBy(x => x.NpcId))
            {
                string q, sp;
                var it = new ListViewItem(p.Name) { Tag = p.NpcId };
                it.SubItems.Add(MiscDatabase.PetQualityNames.TryGetValue(p.Quality, out q) ? q : p.Quality.ToString());
                it.SubItems.Add(MiscDatabase.PetSpeciesNames.TryGetValue(p.Species, out sp) ? sp : p.Species.ToString());
                it.SubItems.Add(PillDatabase.ElementName(p.Element));
                it.SubItems.Add(PetItemName(p.ContractItemId) + " ×" + p.ContractItemCount.ToString("N0"));
                int prk;
                it.SubItems.Add(petRanksInSave.TryGetValue(p.NpcId, out prk) ? MiscDatabase.PetRankName(prk) + (petTeamInSave.Contains(p.NpcId) ? " · 出战" : "") : petIdsInSave.Contains(p.NpcId) ? "出现" : "");
                if (petRanksInSave.ContainsKey(p.NpcId)) it.BackColor = Color.FromArgb(225, 248, 230);
                if (p.NpcId == selectedPetId) it.Selected = true;
                lvPets.Items.Add(it);
            }
            lvPets.EndUpdate();
            if (selectedPetId != 0) SelectPet(selectedPetId);
        }

        private void SelectPet(int npcId)
        {
            var p = MiscDatabase.Pets.FirstOrDefault(x => x.NpcId == npcId);
            if (p == null) return;
            selectedPetId = npcId;
            string q, sp;
            string qn = MiscDatabase.PetQualityNames.TryGetValue(p.Quality, out q) ? q : p.Quality.ToString();
            string spn = MiscDatabase.PetSpeciesNames.TryGetValue(p.Species, out sp) ? sp : p.Species.ToString();
            lblPetTitle.Text = string.Format("{0}　（{1} · {2} · {3}行）", p.Name, qn, spn, PillDatabase.ElementName(p.Element));
            bool have = currentSlot != null;
            var sb = new StringBuilder();
            sb.AppendLine("在哪里：" + (p.Location.Length > 0 ? p.Location : "未知") + (p.NeedPlayerRealm > 0 ? string.Format("（主角达到{0}后出现）", RealmNameOf(p.NeedPlayerRealm)) : ""));
            sb.AppendLine(string.Format("结契：{0} ×{1:N0}{2}", PetItemName(p.ContractItemId), p.ContractItemCount, have ? string.Format("（背包里有 {0:N0}）", GetBagItemTotal(p.ContractItemId)) : ""));
            sb.AppendLine("初始等阶：" + MiscDatabase.PetRankName(p.InitialRank));
            if (p.InitialActiveSkill > 0) sb.AppendLine(string.Format("主动灵技【{0}】：{1}", MiscDatabase.PetSkillName(p.InitialActiveSkill), MiscDatabase.PetSkillDesc(p.InitialActiveSkill)));
            sb.AppendLine();
            List<PetStageInfo> st;
            if (MiscDatabase.PetStages.TryGetValue(p.NpcId, out st))
                foreach (var s in st.OrderBy(x => x.Rank))
                {
                    var mats = new List<string>();
                    if (s.Material > 0 && s.MaterialCount > 0) mats.Add("培养 " + PetItemName(s.Material) + " ×" + s.MaterialCount);
                    if (s.BreakMaterial > 0 && s.BreakCount > 0) mats.Add("突破 " + PetItemName(s.BreakMaterial) + " ×" + s.BreakCount);
                    sb.AppendLine(string.Format("■ {0}（第 {1} 阶）{2}", MiscDatabase.PetRankName(s.Rank), s.Rank,
                        s.Rank <= p.InitialRank ? "　—— 结契时就有" : "　—— " + (mats.Count > 0 ? string.Join("，", mats) : "不需要材料")));
                    if (s.ActiveSkill > 0 && s.ActiveSkill != p.InitialActiveSkill) sb.AppendLine(string.Format("    主动灵技【{0}】：{1}", MiscDatabase.PetSkillName(s.ActiveSkill), MiscDatabase.PetSkillDesc(s.ActiveSkill)));
                    sb.AppendLine("    被动灵技二选一：");
                    sb.AppendLine(string.Format("      A【{0}】{1}", MiscDatabase.PetSkillName(s.PassiveA), MiscDatabase.PetSkillDesc(s.PassiveA)));
                    sb.AppendLine(string.Format("      B【{0}】{1}", MiscDatabase.PetSkillName(s.PassiveB), MiscDatabase.PetSkillDesc(s.PassiveB)));
                }
            var grow = PetGrowNeeds(p);
            sb.AppendLine();
            sb.AppendLine("培养到" + MiscDatabase.PetRankName(PetMaxRank(p)) + "一共要：" + (grow.Count == 0 ? "不需要材料" :
                string.Join("，", grow.Select(kv => string.Format("{0} ×{1:N0}{2}", PetItemName(kv.Key), kv.Value, have ? string.Format("（有 {0:N0}）", GetBagItemTotal(kv.Key)) : "")))));
            sb.AppendLine();
            sb.AppendLine("说明：结契要在游戏里找到它、用信物完成，这一页能把要用的物品补进背包；结契之后可以在下面直接改等阶和每阶的被动灵技（A / B 二选一）。");
            txtPetInfo.Text = sb.ToString();
            btnPetContractItems.Enabled = have && PetContractNeeds(p).Count > 0;
            btnPetGrowItems.Enabled = have && grow.Count > 0;

            int cur = -1;
            bool contracted = have && petRanksInSave.TryGetValue(p.NpcId, out cur);
            if (!contracted) cur = -1;
            cmbPetRank.Items.Clear();
            for (int r = 0; r <= Math.Max(PetMaxRank(p), 0); r++)
                cmbPetRank.Items.Add(r + " · " + MiscDatabase.PetRankName(r) + (r > PetMaxOpenRank ? "（未开放）" : ""));
            if (contracted && cur >= 0 && cur < cmbPetRank.Items.Count) cmbPetRank.SelectedIndex = cur;
            cmbPetRank.Enabled = btnPetRank.Enabled = contracted;
            FillPetPassiveCombos(p.NpcId, contracted ? cur : -1);
            if (contracted)
            {
                var e = FindPetEntry(p.NpcId);
                var ps = e != null ? e.GetMapValue("passives") : null;
                var picked = new List<string>();
                if (ps != null && ps.Kind == MsgPackKind.Array)
                    for (int i = 0; i < ps.ArrayItems.Count; i++)
                    {
                        long v = ps.ArrayItems[i].AsInt64(0);
                        if (i + 1 <= cur) picked.Add(string.Format("第 {0} 阶：{1}", i + 1, v == 0 ? "还没选" : MiscDatabase.PetSkillName((int)v)));
                    }
                txtPetInfo.Text = string.Format("★ 你已结契：当前{0}{1}{2}\r\n\r\n", MiscDatabase.PetRankName(cur), petTeamInSave.Contains(p.NpcId) ? "，在出战队伍里" : "",
                    picked.Count > 0 ? "。被动灵技：" + string.Join("；", picked) : "") + txtPetInfo.Text;
            }
        }

        // 下拉框：每阶一个，A / B 二选一；只有已到达的阶可以改；还没到的阶预选 A，升阶时用它填新槽
        private void FillPetPassiveCombos(int npcId, int curRank)
        {
            List<PetStageInfo> st;
            MiscDatabase.PetStages.TryGetValue(npcId, out st);
            var e = curRank >= 0 ? FindPetEntry(npcId) : null;
            var ps = e != null ? e.GetMapValue("passives") : null;
            for (int i = 0; i < 3; i++)
            {
                var cb = cmbPetPassive[i];
                cb.Items.Clear();
                petPassiveIds[i, 0] = petPassiveIds[i, 1] = 0;
                var s = st != null ? st.FirstOrDefault(x => x.Rank == i + 1) : null;
                if (s == null) { cb.Enabled = false; continue; }
                petPassiveIds[i, 0] = s.PassiveA; petPassiveIds[i, 1] = s.PassiveB;
                cb.Items.Add(string.Format("{0}阶 A·{1}", i + 1, MiscDatabase.PetSkillName(s.PassiveA)));
                cb.Items.Add(string.Format("{0}阶 B·{1}", i + 1, MiscDatabase.PetSkillName(s.PassiveB)));
                long v = ps != null && ps.Kind == MsgPackKind.Array && i < ps.ArrayItems.Count ? ps.ArrayItems[i].AsInt64(0) : 0;
                cb.SelectedIndex = v == s.PassiveB && v != 0 ? 1 : v == s.PassiveA && v != 0 ? 0 : (i + 1 > curRank ? 0 : -1);
                cb.Enabled = curRank >= i + 1;
            }
            btnPetPassive.Enabled = curRank >= 1 && cmbPetPassive.Any(c => c.Enabled);
        }

        private int PickedPetPassive(int i)
        {
            int k = cmbPetPassive[i].SelectedIndex;
            return k < 0 || k > 1 ? 0 : petPassiveIds[i, k];
        }

        private static void EnsurePetPassiveSlots(MsgPackNode e, int n)
        {
            var ps = e.GetMapValue("passives");
            if (ps == null || ps.Kind != MsgPackKind.Array) { ps = MsgPackNode.CreateArray(); e.SetMapValue("passives", ps); }
            while (ps.ArrayItems.Count < n) { var z = MsgPackNode.CreateInt(0); z.Parent = ps; ps.ArrayItems.Add(z); ps.MarkModified(); }
        }

        private void SetPetPassivesAndWrite()
        {
            if (currentSlot == null || selectedPetId == 0) return;
            var p = MiscDatabase.Pets.FirstOrDefault(x => x.NpcId == selectedPetId);
            if (p == null) return;
            var picks = new int[3];
            for (int i = 0; i < 3; i++) picks[i] = PickedPetPassive(i);
            ReloadIfDiskChanged();
            var e = FindPetEntry(p.NpcId);
            if (e == null) { MessageBox.Show(this, "最新的存档里没有这只灵宠了，请刷新后再试。", "提示"); RefreshPetTab(); return; }
            int rank = e.GetMapValue("rank") != null ? e.GetMapValue("rank").AsInt32(0) : 0;
            var ps = e.GetMapValue("passives");
            var changes = new List<string>();
            for (int i = 0; i < Math.Min(3, rank); i++)
            {
                if (picks[i] == 0) continue;
                long old = ps != null && ps.Kind == MsgPackKind.Array && i < ps.ArrayItems.Count ? ps.ArrayItems[i].AsInt64(0) : 0;
                if (old == picks[i]) continue;
                changes.Add(string.Format("• 第 {0} 阶：{1} → {2}\n    {3}", i + 1, old == 0 ? "还没选" : MiscDatabase.PetSkillName((int)old), MiscDatabase.PetSkillName(picks[i]), MiscDatabase.PetSkillDesc(picks[i])));
            }
            if (changes.Count == 0) { lblStatus.Text = "【" + p.Name + "】的被动灵技没有变化，没有写入。"; return; }
            if (MessageBox.Show(this, "改【" + p.Name + "】的被动灵技：\n" + string.Join("\n", changes) + "\n\n（写入前会自动备份）", "改灵宠被动", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            EnsurePetPassiveSlots(e, Math.Min(3, rank));
            ps = e.GetMapValue("passives");
            for (int i = 0; i < Math.Min(3, rank); i++)
                if (picks[i] != 0 && ps.ArrayItems[i].AsInt64(0) != picks[i]) ps.ArrayItems[i].SetIntValue(picks[i]);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshPetTab();
            lblStatus.Text = string.Format("✅ 已改【{0}】的 {1} 个被动灵技，并写入 [{2}]。", p.Name, changes.Count, currentSlot.SlotName);
        }

        private void SetPetRankAndWrite()
        {
            if (currentSlot == null || selectedPetId == 0 || cmbPetRank.SelectedIndex < 0) return;
            var p = MiscDatabase.Pets.FirstOrDefault(x => x.NpcId == selectedPetId);
            if (p == null) return;
            int rank = cmbPetRank.SelectedIndex;
            ReloadIfDiskChanged();
            var e = FindPetEntry(p.NpcId);
            if (e == null) { MessageBox.Show(this, "最新的存档里没有这只灵宠了，请刷新后再试。", "提示"); RefreshPetTab(); return; }
            var rn = e.GetMapValue("rank");
            int old = rn != null ? rn.AsInt32(0) : 0;
            if (old == rank) { lblStatus.Text = "【" + p.Name + "】已经是" + MiscDatabase.PetRankName(rank) + "，没有写入。"; return; }
            var warn = new List<string>();
            if (rank > PetMaxOpenRank) warn.Add(MiscDatabase.PetRankName(rank) + "对应元婴期，游戏当前版本还没开放灵宠的这一阶突破，改了可能显示异常。");
            int pr = GetPlayerRealm();
            if (pr > 0 && rank + 1 > pr && rank <= PetMaxOpenRank) warn.Add(string.Format("灵宠的{0}对应{1}，比你现在的境界高。", MiscDatabase.PetRankName(rank), RealmNameOf(rank + 1)));
            string msg = string.Format("把【{0}】从{1}改为{2}？\n\n{3}• 突破要的材料不会扣，主动灵技随等阶自动变化。\n• {4}\n（写入前会自动备份）",
                p.Name, MiscDatabase.PetRankName(old), MiscDatabase.PetRankName(rank),
                warn.Count > 0 ? "⚠ " + string.Join("\n⚠ ", warn) + "\n\n" : "",
                rank > old ? "新解锁的被动灵技按下面「被动灵技」里选的写入（默认 A），以后也可以在这里改。" : "高于新等阶的被动灵技会清掉。");
            if (MessageBox.Show(this, msg, "改灵宠等阶", MessageBoxButtons.YesNo, warn.Count > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Question) != DialogResult.Yes) return;
            var newPicks = new int[3];
            for (int i = 0; i < 3; i++) newPicks[i] = PickedPetPassive(i) != 0 ? PickedPetPassive(i) : petPassiveIds[i, 0];
            if (rn != null && rn.Kind != MsgPackKind.Nil) rn.SetIntValue(rank); else e.SetMapValue("rank", MsgPackNode.CreateInt(rank));
            if (rank > old) EnsurePetPassiveSlots(e, Math.Min(3, rank));
            var ps = e.GetMapValue("passives");
            if (ps != null && ps.Kind == MsgPackKind.Array)
            {
                for (int i = rank; i < ps.ArrayItems.Count; i++)
                    if (ps.ArrayItems[i].AsInt64(0) != 0) ps.ArrayItems[i].SetIntValue(0);
                for (int i = 0; i < Math.Min(rank, ps.ArrayItems.Count); i++)   // 新到达的阶：空槽填上选的（默认 A）
                    if (ps.ArrayItems[i].AsInt64(0) == 0 && newPicks[i] != 0) ps.ArrayItems[i].SetIntValue(newPicks[i]);
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshPetTab();
            lblStatus.Text = string.Format("✅ 已把【{0}】改为{1}，并写入 [{2}]。", p.Name, MiscDatabase.PetRankName(rank), currentSlot.SlotName);
        }

        private static string RealmShort(int realmId) { return RealmNameOf(realmId).TrimEnd('期'); }

        private static string RealmNameOf(int realmId)
        {
            RealmInfo r;
            return MiscDatabase.Realms.TryGetValue(realmId, out r) ? r.Name : ("境界 " + realmId);
        }

        // 把一组物品补到"至少有这么多"：已经够的不动，不够的补差额；只写一次存档
        private void TopUpItemsAndWrite(List<KeyValuePair<int, long>> needs, string purpose)
        {
            if (currentSlot == null || needs == null || needs.Count == 0) return;
            ReloadIfDiskChanged();
            if (GetBagItemsNode() == null || GetBagNode() == null) { MessageBox.Show(this, "存档里没找到背包数据。", "错误"); return; }
            var todo = new List<Tuple<ItemInfo, long, long>>();   // 物品, 现有, 目标
            var blocked = new List<string>();
            foreach (var kv in needs)
            {
                ItemInfo info;
                if (!GameDatabase.Items.TryGetValue(kv.Key, out info)) { blocked.Add("物品 " + kv.Key + "（数据里没有）"); continue; }
                long have = GetBagItemTotal(kv.Key);
                if (have >= kv.Value) continue;
                if (info.Addable == 0 || info.Format != 0) { blocked.Add(info.Name + "（不能凭空添加）"); continue; }
                todo.Add(Tuple.Create(info, have, kv.Value));
            }
            if (todo.Count == 0)
            {
                lblStatus.Text = blocked.Count > 0 ? "没有可以补的物品：" + string.Join("、", blocked) : "背包里的物品已经够" + purpose + "了。";
                return;
            }
            long newCells = todo.Sum(t => { long missing = t.Item3 - t.Item2; return (missing + t.Item1.MaxPerGrid - 1) / t.Item1.MaxPerGrid; });
            if (newCells > MaxNewStacksPerAdd) { MessageBox.Show(this, string.Format("要新开大约 {0} 格，太多了（一次最多 {1} 格）。", newCells, MaxNewStacksPerAdd), "数量太多"); return; }
            var lines = todo.Select(t => string.Format("• {0}：{1:N0} → {2:N0}{3}", t.Item1.Name, t.Item2, t.Item3,
                t.Item1.Addable == 2 ? "（未验证）" : t.Item1.Addable == 3 ? "（任务物品）" : "")).ToList();
            bool risky = todo.Any(t => t.Item1.Addable == 2 || t.Item1.Addable == 3);
            string msg = "为了" + purpose + "，要把这些物品补到需要的数量：\n" + string.Join("\n", lines) +
                (blocked.Count > 0 ? "\n\n这些补不了：" + string.Join("、", blocked) : "") +
                (risky ? "\n\n标“未验证”的物品在你的存档里从没出现过，无法确认游戏用什么格式保存，添加后可能显示异常。" : "") +
                "\n（写入前会自动备份，可以撤销）\n\n确定要写入吗？";
            if (MessageBox.Show(this, msg, risky ? "未验证的物品" : "确认", MessageBoxButtons.YesNo, risky ? MessageBoxIcon.Warning : MessageBoxIcon.Question) != DialogResult.Yes) return;
            foreach (var t in todo) SetBagItemTotal(t.Item1.Id, t.Item3);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshBagListView();
            RefreshPetTab();
            lblStatus.Text = string.Format("✅ 已为{0}补齐 {1} 种物品（{2}），并写入 [{3}]。", purpose, todo.Count,
                string.Join("、", todo.Select(t => t.Item1.Name + "×" + (t.Item3 - t.Item2).ToString("N0"))), currentSlot.SlotName);
        }

        // =========================================================================
        // 8.6 法宝词条
        //   背包 bag.items 里格式编号 2 的是法宝：
        //     alchemy_attrs   = [[属性ID, 数值], ...]          主属性（整数）
        //     alchemy_affixes = [{slot_index, config_id, value(float)}, ...]  词条
        //     pending_alchemy_affixes = 洗练后还没确认的词条
        //   词条定义来自 tbalchemyartifactaffixpool（内置为 affix_db.tsv）
        // =========================================================================
        private ListView lvArtifacts;
        private Label lblArtTitle;
        private Label[] lblArtAttr = new Label[3];
        private NumericUpDown[] numArtAttr = new NumericUpDown[3];
        // 灵纹（词条）条数：游戏里 炼气 2 / 筑基 3 / 结丹 4 条（结丹期版本起最多 4 条）
        private const int MaxArtifactAffixes = 4;
        private ComboBox[] cmbArtAffix = new ComboBox[MaxArtifactAffixes];
        private NumericUpDown[] numArtAffix = new NumericUpDown[MaxArtifactAffixes];
        private Label[] lblArtAffixRange = new Label[MaxArtifactAffixes];
        private CheckBox chkArtAllowOutOfRange;
        private CheckBox chkArtClearPending;
        private Label lblArtPending;
        private long selectedArtifactUid = -1;
        private int selectedArtifactAttrCount = 0;
        private int selectedArtifactAffixCount = 0;
        // 炼器品阶名：从游戏表 tbalchemyscoretier 读（misc_db 的 atier 段），游戏改名时重新生成数据即可
        private static string[] TierNames
        {
            get
            {
                int max = MiscDatabase.ArtifactTiers.Count > 0 ? MiscDatabase.ArtifactTiers.Keys.Max() : 4;
                var arr = new string[max + 1];
                arr[0] = "";
                for (int i = 1; i <= max; i++) { string n; arr[i] = MiscDatabase.ArtifactTiers.TryGetValue(i, out n) ? n : ("第" + i + "阶"); }
                return arr;
            }
        }

        private void BuildArtifactTab(TabPage tab)
        {
            var split = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel1 };
            Shown += (s, e) => { try { split.SplitterDistance = 430; } catch { } };
            tab.Enter += (s, e) => { try { if (split.SplitterDistance < 300) split.SplitterDistance = 430; } catch { } };

            // 左：法宝列表
            var pnlLeft = split.Panel1;
            pnlLeft.Padding = new Padding(8);
            var lblList = new Label { Text = "背包里的法宝（只有炼制出来的才有词条）", Dock = DockStyle.Top, Height = 26, Font = new Font(Font, FontStyle.Bold) };
            lvArtifacts = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = false
            };
            lvArtifacts.Columns.Add("名称", 120);
            lvArtifacts.Columns.Add("品阶", 55);
            lvArtifacts.Columns.Add("评分", 50);
            lvArtifacts.Columns.Add("装备中", 55);
            lvArtifacts.Columns.Add("词条", 120);
            lvArtifacts.SelectedIndexChanged += (s, e) =>
            {
                if (lvArtifacts.SelectedItems.Count > 0) SelectArtifact((long)lvArtifacts.SelectedItems[0].Tag);
            };
            pnlLeft.Controls.Add(lvArtifacts);
            pnlLeft.Controls.Add(lblList);

            // 右：编辑区
            var pnlRight = split.Panel2;
            pnlRight.Padding = new Padding(12);
            pnlRight.AutoScroll = true;

            lblArtTitle = new Label { Text = "请在左边选一件法宝", Location = new Point(12, 10), AutoSize = true, Font = new Font(Font.FontFamily, 12f, FontStyle.Bold), ForeColor = Color.FromArgb(25, 65, 120) };

            var grpAttr = new GroupBox { Text = "主属性", Location = new Point(12, 42), Size = new Size(700, 120) };
            for (int i = 0; i < 3; i++)
            {
                lblArtAttr[i] = new Label { Location = new Point(16, 28 + i * 30), Size = new Size(120, 22), Text = "" };
                numArtAttr[i] = new NumericUpDown { Location = new Point(140, 25 + i * 30), Width = 110, Minimum = 0, Maximum = 999999 };
                grpAttr.Controls.Add(lblArtAttr[i]);
                grpAttr.Controls.Add(numArtAttr[i]);
            }

            var grpAffix = new GroupBox { Text = "词条（下拉框选词条，右边填数值）", Location = new Point(12, 172), Size = new Size(700, 200) };
            for (int i = 0; i < MaxArtifactAffixes; i++)
            {
                int idx = i;
                var lbl = new Label { Text = "词条 " + (i + 1) + "：", Location = new Point(16, 30 + i * 40), AutoSize = true };
                cmbArtAffix[i] = new ComboBox { Location = new Point(80, 26 + i * 40), Width = 380, DropDownStyle = ComboBoxStyle.DropDownList, DropDownWidth = 460, MaxDropDownItems = 25 };
                foreach (var a in GameDatabase.AffixList) cmbArtAffix[i].Items.Add(a);
                cmbArtAffix[i].SelectedIndexChanged += (s, e) => UpdateAffixRangeLabel(idx);
                numArtAffix[i] = new NumericUpDown { Location = new Point(470, 26 + i * 40), Width = 90, DecimalPlaces = 2, Increment = 0.1m, Minimum = -9999, Maximum = 9999 };
                lblArtAffixRange[i] = new Label { Location = new Point(568, 30 + i * 40), Size = new Size(125, 22), ForeColor = Color.FromArgb(90, 90, 90) };
                grpAffix.Controls.AddRange(new Control[] { lbl, cmbArtAffix[i], numArtAffix[i], lblArtAffixRange[i] });
            }

            chkArtAllowOutOfRange = new CheckBox { Text = "允许数值超出游戏正常范围（不推荐）", Location = new Point(16, 382), AutoSize = true };
            lblArtPending = new Label { Location = new Point(16, 410), Size = new Size(690, 22), ForeColor = Color.FromArgb(150, 90, 20) };
            chkArtClearPending = new CheckBox { Text = "同时清除这件法宝\"洗练后还没确认\"的词条", Location = new Point(16, 434), AutoSize = true, Checked = true };

            var btnApply = new Button
            {
                Text = "写入这件法宝的修改",
                Location = new Point(16, 468),
                Size = new Size(230, 36),
                BackColor = Color.FromArgb(22, 120, 70),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font(Font, FontStyle.Bold)
            };
            btnApply.Click += (s, e) => ApplyArtifactEdits();

            var lblNote = new Label
            {
                Text = "说明：词条数值按游戏规则限制在该词条的最小~最大值之间；标\"⚠未实装\"的是游戏自己标注还没启用的词条，选了可能没效果。\r\n改词条不会重算评分；要改品阶（会按炼制原型重设主属性和评分）请用下面的按钮。",
                Location = new Point(16, 514),
                Size = new Size(700, 64),
                ForeColor = Color.FromArgb(120, 90, 40)
            };

            // 品阶 / 加词条槽
            var grpTier = new GroupBox { Text = "品阶 && 词条槽（单独写入）", Location = new Point(12, 584), Size = new Size(700, 64) };
            var lblTier = new Label { Text = "品阶：", Location = new Point(14, 28), AutoSize = true };
            cmbArtTier = new ComboBox { Location = new Point(60, 24), Width = 90, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbArtTier.Items.AddRange(TierNames.Skip(1).Cast<object>().ToArray());
            var btnTier = new Button { Text = "改品阶（重设主属性和评分）", Location = new Point(160, 21), Size = new Size(230, 30) };
            btnTier.Click += (s, e) => SetArtifactTierAndWrite();
            var btnAddAffix = new Button { Text = "➕ 加一条词条槽（炼气2/筑基3/结丹4）", Location = new Point(400, 21), Size = new Size(260, 30) };
            btnAddAffix.Click += (s, e) => AddArtifactAffixSlotAndWrite();
            grpTier.Controls.AddRange(new Control[] { lblTier, cmbArtTier, btnTier, btnAddAffix });

            var lblSigMoved = new Label { Text = "本命法宝在左侧单独的【本命法宝】页里。", Location = new Point(12, 668), AutoSize = true, ForeColor = Color.Gray };
            pnlRight.Controls.AddRange(new Control[] { lblArtTitle, grpAttr, grpAffix, chkArtAllowOutOfRange, lblArtPending, chkArtClearPending, btnApply, lblNote, grpTier, lblSigMoved });
            tab.Controls.Add(split);
            SetArtifactEditorEnabled(false);
        }

        private void SetArtifactEditorEnabled(bool on)
        {
            for (int i = 0; i < 3; i++)
            {
                numArtAttr[i].Enabled = on && i < selectedArtifactAttrCount;
                lblArtAttr[i].Visible = numArtAttr[i].Visible = i < selectedArtifactAttrCount;
            }
            for (int i = 0; i < MaxArtifactAffixes; i++)
                cmbArtAffix[i].Enabled = numArtAffix[i].Enabled = on && i < selectedArtifactAffixCount;
        }

        private void UpdateAffixRangeLabel(int i)
        {
            var a = cmbArtAffix[i].SelectedItem as AffixInfo;
            lblArtAffixRange[i].Text = a == null ? "" : string.Format("范围 {0} ~ {1}", a.Min, a.Max);
        }

        private IEnumerable<MsgPackNode> EnumerateArtifactCells()
        {
            var items = GetBagItemsNode();
            if (items == null) yield break;
            foreach (var cell in items.ArrayItems)
            {
                if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                if (cell.ArrayItems[0].AsInt64(-1) != 2 || cell.ArrayItems[1].Kind != MsgPackKind.Map) continue;
                yield return cell.ArrayItems[1];
            }
        }

        private MsgPackNode FindArtifactByUid(long uid)
        {
            foreach (var m in EnumerateArtifactCells())
            {
                var u = m.GetMapValue("uid");
                if (u != null && u.AsInt64(-1) == uid) return m;
            }
            return null;
        }

        private string DescribeAffix(MsgPackNode affix)
        {
            var cid = affix.GetMapValue("config_id");
            var val = affix.GetMapValue("value");
            AffixInfo a;
            if (cid == null || !GameDatabase.Affixes.TryGetValue(cid.AsInt32(0), out a)) return "?";
            double v = val != null ? val.AsDouble(0) : 0;
            return a.DescTemplate.Replace("{0}", v.ToString("0.##"));
        }

        // ---------------- 本命法宝（只读） ----------------
        //   playerModel.signature_artifact：
        //     signature_artifact_id         当前本命法宝的物品 ID（nil = 还没选）
        //     signature_nurture_counts      {统计项: 次数}，温养两项成长按各自的统计项累计（没选之前也会记）
        //     signature_refine_unlocked / signature_refine_ids   已解锁 / 已祭炼的祭炼条目
        //     signature_change_cooldown_until_units             更换冷却（游戏时间单位，0 = 没有冷却）
        //   成长数值由游戏按次数实时换算，存档里只有次数（没有单独存加了多少属性），所以改次数就是改温养进度
        private TextBox txtSigArt;
        private readonly Dictionary<int, NumericUpDown> numSigCount = new Dictionary<int, NumericUpDown>();   // 统计项 → 次数
        private readonly Dictionary<int, Label> lblSigStage = new Dictionary<int, Label>();
        private readonly Dictionary<int, GroupBox> grpSigArt = new Dictionary<int, GroupBox>();             // 本命法宝 id → 分组框
        private readonly Dictionary<int, long> sigCountsInSave = new Dictionary<int, long>();
        // 游戏算温养次数的来源（反汇编 SignatureArtifactNurture.EffectiveCount 核对，四件法宝 8 个数值和游戏界面一致）：
        //   1 结为同道或道侣的不同的人 = signature_nurture_bonds 名单人数（只读）
        //   2 疏经导脉或留影          = signature_nurture_counts[2]
        //   3 亲手击杀修士            = 成就统计 metric_progresses[63]（STAT_CULTIVATOR_KILL_COUNT）
        //   4 偷窃或强取              = 成就统计 [79]（STAT_STEAL_SUCCESS_COUNT）+ signature_nurture_counts[4]
        //   5 交付委托                = 成就统计 [84]（城镇委托）+ [40]（宗门任务）
        //   6 完成不同的奇遇          = 已完成的奇遇任务数（留影录奇遇 + 窃穹会追猎各幕，去重；只读）
        //   7 击杀妖兽                = signature_nurture_counts[7]
        //   8 炼丹或炼器成功          = signature_nurture_counts[8] + signature_pill_success_count + signature_forge_success_count
        // 修改器只改「可改的那一份」（下表），别的来源当固定值：界面上填的是总次数，写入时减掉固定值
        private const int SigMetricBonds = 1, SigMetricAdventures = 6;
        private static readonly Dictionary<int, int> SigMetricAchievement = new Dictionary<int, int> { { 3, 63 }, { 5, 84 } };   // 改这几项会改成就统计
        private static readonly HashSet<int> SigMetricNurture = new HashSet<int> { 2, 4, 7, 8 };                                  // 改 signature_nurture_counts
        private static bool SigMetricEditable(int metric) { return SigMetricAchievement.ContainsKey(metric) || SigMetricNurture.Contains(metric); }
        private readonly Dictionary<int, long> sigFixedInSave = new Dictionary<int, long>();   // 统计项 → 不归修改器改的那部分
        private ListView lvSigRefine;
        private Label lblSigRefine;
        private Button btnSigRefineWrite;
        private Button btnSigWrite;
        private bool sigLoading;
        private const string SigOldSaveHint = "这是结丹期更新之前的存档，里面还没有温养数据。\r\n先用新版游戏读一次这个存档再存档：游戏会按你以前的记录补上初始的温养次数。之后再来这里改。";

        private static IEnumerable<SigArtifactInfo> SelectableSigArtifacts()
        {
            return MiscDatabase.SigArtifacts.Values.Where(x => x.G1Metric > 0 && x.G2Metric > 0).OrderBy(x => x.Id);
        }

        private void BuildSigTab(TabPage tab)
        {
            var pnl = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(10) };
            var lblIntro = new Label
            {
                Location = new Point(12, 8), Size = new Size(1180, 40), ForeColor = Color.FromArgb(45, 75, 110),
                Text = "温养次数在选本命法宝之前就开始累计，换法宝也不清零。每项分两段：结丹期只算第一段（攒够次数加到第一段上限）；元婴期起累计次数继续往上算，攒到总次数补到总上限。\r\n" +
                       "加成按游戏同款公式算（每段越往后每次加得越多），和游戏本命法宝界面的「当前已增加」一致。填的是游戏算的总次数，有的来源修改器不改（见每行说明）。"
            };
            txtSigArt = new TextBox { Location = new Point(12, 52), Size = new Size(1180, 150), Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.FromArgb(250, 250, 242) };
            pnl.Controls.Add(lblIntro);
            pnl.Controls.Add(txtSigArt);

            int idx = 0;
            foreach (var a in SelectableSigArtifacts())
            {
                var g = new GroupBox { Text = string.Format("{0}「{1}」", a.Name, a.NurtureName), Location = new Point(12 + (idx % 2) * 596, 212 + (idx / 2) * 178), Size = new Size(584, 168) };
                grpSigArt[a.Id] = g;
                AddSigRow(g, 0, a.G1Metric, a.G1Desc, GameDatabase.AttrName(a.G1Attr), a.G1TotalCount);
                AddSigRow(g, 1, a.G2Metric, a.G2Desc, GameDatabase.AttrName(a.G2Attr), a.G2TotalCount);
                pnl.Controls.Add(g);
                idx++;
            }
            int by = 212 + ((idx + 1) / 2) * 178 + 4;
            btnSigWrite = new Button { Text = "写入温养次数（自动备份）", Location = new Point(12, by), Size = new Size(230, 38), BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnSigWrite.Click += (s, e) => WriteSigCountsAndWrite();
            var btnStage1 = new Button { Text = "八项都填到第一段满", Location = new Point(256, by), Size = new Size(170, 38), FlatStyle = FlatStyle.Flat };
            btnStage1.Click += (s, e) => FillSigCounts(false);
            var btnFull = new Button { Text = "八项都填到满", Location = new Point(436, by), Size = new Size(140, 38), FlatStyle = FlatStyle.Flat };
            btnFull.Click += (s, e) => FillSigCounts(true);
            var btnReset = new Button { Text = "恢复成存档里的值", Location = new Point(586, by), Size = new Size(160, 38), FlatStyle = FlatStyle.Flat };
            btnReset.Click += (s, e) => RefreshSignatureArtifactUI();
            pnl.Controls.AddRange(new Control[] { btnSigWrite, btnStage1, btnFull, btnReset });

            // 祭炼：勾上 = 已获得（存档 signature_refine_ids）；要求的境界高于你现在的境界就不能勾
            var grpRef = new GroupBox { Text = "祭炼效果（当前本命法宝）——勾上表示已获得", Location = new Point(12, by + 50), Size = new Size(1180, 290) };
            lvSigRefine = new ListView { Location = new Point(10, 22), Size = new Size(1158, 190), View = View.Details, CheckBoxes = true, FullRowSelect = true, GridLines = true, HideSelection = false };
            foreach (var c in new[] { new { t = "祭炼", w = 110 }, new { t = "效果", w = 480 }, new { t = "游戏里的解锁条件", w = 330 }, new { t = "需要境界", w = 80 }, new { t = "存档里", w = 120 } })
                lvSigRefine.Columns.Add(c.t, c.w);
            lvSigRefine.ItemCheck += (s, e) =>
            {
                if (sigLoading) return;
                var r = lvSigRefine.Items[e.Index].Tag as SigRefineInfo;
                if (r != null && e.NewValue == CheckState.Checked && r.RequiredRealm > GetPlayerRealm())
                {
                    e.NewValue = e.CurrentValue;
                    lblStatus.Text = string.Format("「{0}」要{1}才能祭炼，你现在是{2}，不能解锁。", r.Name, RealmNameOf(r.RequiredRealm), RealmNameOf(GetPlayerRealm()));
                }
            };
            lblSigRefine = new Label { Location = new Point(10, 218), Size = new Size(1158, 34), ForeColor = Color.FromArgb(120, 90, 40),
                Text = "灰色的条目要更高境界（多为元婴期），游戏这个版本还到不了，所以不能勾。直接解锁不用满足游戏里的条件；取消勾选会把已获得的祭炼去掉。" };
            btnSigRefineWrite = new Button { Text = "写入祭炼（自动备份）", Location = new Point(10, 252), Size = new Size(200, 32), BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnSigRefineWrite.Click += (s, e) => WriteSigRefinesAndWrite();
            var btnRefAll = new Button { Text = "能解锁的全部勾上", Location = new Point(220, 252), Size = new Size(160, 32), FlatStyle = FlatStyle.Flat };
            btnRefAll.Click += (s, e) => { foreach (ListViewItem it in lvSigRefine.Items) { var r = it.Tag as SigRefineInfo; if (r != null && r.RequiredRealm <= GetPlayerRealm()) it.Checked = true; } };
            grpRef.Controls.AddRange(new Control[] { lvSigRefine, lblSigRefine, btnSigRefineWrite, btnRefAll });
            pnl.Controls.Add(grpRef);
            tab.Controls.Add(pnl);
        }

        private void AddSigRow(GroupBox g, int row, int metric, string desc, string attrName, long total)
        {
            int y = 24 + row * 70;
            var lbl = new Label { Text = string.Format("{0}（{1}）", desc, attrName), Location = new Point(12, y + 3), Size = new Size(400, 20) };
            var num = new NumericUpDown { Location = new Point(420, y), Width = 90, Minimum = 0, Maximum = Math.Max(1, total), Tag = metric };
            var lblUnit = new Label { Text = "次", Location = new Point(514, y + 3), AutoSize = true };
            var st = new Label { Location = new Point(12, y + 26), Size = new Size(560, 38), ForeColor = Color.FromArgb(90, 90, 90) };
            num.ValueChanged += (s, e) => { if (!sigLoading) UpdateSigStageLabel(metric); };
            numSigCount[metric] = num;
            lblSigStage[metric] = st;
            g.Controls.AddRange(new Control[] { lbl, num, lblUnit, st });
        }

        // 找到统计项属于哪件本命法宝的哪一项
        private static bool FindSigMetric(int metric, out SigArtifactInfo art, out bool first)
        {
            foreach (var a in SelectableSigArtifacts())
            {
                if (a.G1Metric == metric) { art = a; first = true; return true; }
                if (a.G2Metric == metric) { art = a; first = false; return true; }
            }
            art = null; first = false; return false;
        }

        private void UpdateSigStageLabel(int metric)
        {
            SigArtifactInfo a; bool first;
            NumericUpDown num; Label st;
            if (!FindSigMetric(metric, out a, out first) || !numSigCount.TryGetValue(metric, out num) || !lblSigStage.TryGetValue(metric, out st)) return;
            long c1 = first ? a.G1Stage1Count : a.G2Stage1Count, total = first ? a.G1TotalCount : a.G2TotalCount;
            long b1 = first ? a.G1Stage1Bonus : a.G2Stage1Bonus, cap = first ? a.G1Cap : a.G2Cap;
            long v = (long)num.Value;
            int realm = GetPlayerRealm();
            long shownCap, bonus = SigNurture.Bonus(c1, total, b1, cap, v, realm, out shownCap);
            string now;
            if (realm < SigNurture.CoreRealm) now = "还没到结丹期，游戏不加";
            else if (realm < SigNurture.NascentRealm)
                now = string.Format("+{0} / {1}{2}", bonus, shownCap, v > c1 ? string.Format("（多出的 {0} 次到元婴期才算）", v - c1) : "");
            else now = string.Format("+{0} / {1}{2}", bonus, shownCap, v >= total ? "（已满）" : "");
            long saved; sigCountsInSave.TryGetValue(metric, out saved);
            long fixedPart; sigFixedInSave.TryGetValue(metric, out fixedPart);
            string src;
            switch (metric)
            {
                case SigMetricBonds: src = "按结缘 / 同道名单人数，只读"; break;
                case SigMetricAdventures: src = "按完成的奇遇任务算，只读"; break;
                case 3: src = "读成就统计「累计击杀修士」"; break;
                case 4: src = string.Format("成就统计偷窃 {0} 次 + 另记，改的是另记那份", fixedPart); break;
                case 5: src = string.Format("城镇委托（成就统计）+ 宗门任务 {0} 次，改的是城镇委托", fixedPart); break;
                case 8: src = string.Format("另记 + 本命炼丹 / 炼器成功 {0} 次，改的是另记那份", fixedPart); break;
                default: src = ""; break;
            }
            st.Text = string.Format("结丹段 {0} 次 → +{1}；元婴期累计到 {2} 次 → +{3}。现在：{4}{5}{6}", c1, b1, total, cap, now,
                v != saved ? string.Format("　（存档里是 {0} 次，还没写入）", saved) : "", src.Length > 0 ? "　[" + src + "]" : "");
            st.ForeColor = v != saved ? Color.FromArgb(190, 90, 20) : Color.FromArgb(90, 90, 90);
        }

        private void FillSigCounts(bool full)
        {
            foreach (var a in SelectableSigArtifacts())
            {
                SetSigNum(a.G1Metric, full ? a.G1TotalCount : a.G1Stage1Count);
                SetSigNum(a.G2Metric, full ? a.G2TotalCount : a.G2Stage1Count);
            }
            lblStatus.Text = (full ? "已把能改的几项都填到满" : "已把能改的几项都填到第一段满") + "（已经更高的不降；名单人数、奇遇两项只读），点【写入温养次数】才会写进存档。";
        }

        private void SetSigNum(int metric, long target)
        {
            NumericUpDown n;
            if (!numSigCount.TryGetValue(metric, out n) || !n.Enabled) return;
            if (n.Value < target) n.Value = Math.Min(n.Maximum, target);   // 只往上填，已经更高的保留
        }

        private MsgPackNode GetAchievementProgressNode(bool create)
        {
            var pm = GetPlayerModelNode();
            var ac = pm != null ? pm.GetMapValue("achievement_component") : null;
            if (ac == null || ac.Kind != MsgPackKind.Map) return null;
            var mp = ac.GetMapValue("metric_progresses");
            if ((mp == null || mp.Kind != MsgPackKind.Map) && create) { mp = MsgPackNode.CreateMap(); ac.SetMapValue("metric_progresses", mp); }
            return mp != null && mp.Kind == MsgPackKind.Map ? mp : null;
        }

        private long AchievementProgress(int id)
        {
            var mp = GetAchievementProgressNode(false);
            var v = mp != null ? mp.GetMapValueByInt(id) : null;
            return v != null ? Math.Max(0, v.AsInt64(0)) : 0;
        }

        private static long NurtureCount(MsgPackNode sa, int metric)
        {
            var cn = sa.GetMapValue("signature_nurture_counts");
            var n = cn != null && cn.Kind == MsgPackKind.Map ? cn.GetMapValueByInt(metric) : null;
            return n != null ? Math.Max(0, n.AsInt64(0)) : 0;
        }

        // 已完成的不同奇遇（游戏 CompletedAdventures：奇遇任务里 state = 3 的个数）
        private int CompletedAdventureCount()
        {
            var pm = GetPlayerModelNode();
            var qc = pm != null ? pm.GetMapValue("questComponent") : null;
            var qs = qc != null ? qc.GetMapValue("quests") : null;
            if (qs == null || qs.Kind != MsgPackKind.Map) return 0;
            int n = 0;
            foreach (var kv in qs.MapEntries)
            {
                if (!MiscDatabase.SigAdventureQuests.Contains(kv.Key.AsInt32(0)) || kv.Value.Kind != MsgPackKind.Map) continue;
                var st = kv.Value.GetMapValue("state");
                if (st != null && st.AsInt32(0) == 3) n++;
            }
            return n;
        }

        // 不归修改器改的那部分次数（别的来源，游戏一起加进去）
        private long GetSigFixedCount(MsgPackNode sa, int metric)
        {
            switch (metric)
            {
                case SigMetricBonds:
                    var b = sa.GetMapValue("signature_nurture_bonds");
                    return b != null && b.Kind == MsgPackKind.Array && b.ArrayItems != null ? b.ArrayItems.Count : 0;
                case SigMetricAdventures: return CompletedAdventureCount();
                case 4: return AchievementProgress(79);
                case 5: return AchievementProgress(40);
                case 8:
                    {
                        var p = sa.GetMapValue("signature_pill_success_count"); var f = sa.GetMapValue("signature_forge_success_count");
                        return (p != null ? Math.Max(0, p.AsInt64(0)) : 0) + (f != null ? Math.Max(0, f.AsInt64(0)) : 0);
                    }
                default: return 0;
            }
        }

        // 修改器能改的那部分次数
        private long GetSigEditableCount(MsgPackNode sa, int metric)
        {
            int ach;
            if (SigMetricAchievement.TryGetValue(metric, out ach)) return AchievementProgress(ach);
            return SigMetricNurture.Contains(metric) ? NurtureCount(sa, metric) : 0;
        }

        // 某个温养统计项游戏算出来的总次数
        private long GetSigMetricCount(MsgPackNode sa, int metric)
        {
            return GetSigFixedCount(sa, metric) + GetSigEditableCount(sa, metric);
        }

        private void WriteSigCountsAndWrite()
        {
            if (currentSlot == null) return;
            ReloadIfDiskChanged();
            var pm = GetPlayerModelNode();
            var sa = pm != null ? pm.GetMapValue("signature_artifact") : null;
            if (sa == null || sa.Kind != MsgPackKind.Map) { MessageBox.Show(this, "这个存档里没有本命法宝数据（结丹期之前的版本）。", "提示"); return; }
            var cn = sa.GetMapValue("signature_nurture_counts");
            if (cn == null || cn.Kind != MsgPackKind.Map)
            {
                // 更新前的旧存档没有温养数据：新版游戏读档时会按历史记录补上初始次数，抢先写进去可能让游戏跳过这一步
                MessageBox.Show(this, SigOldSaveHint, "提示");
                return;
            }
            var changes = new List<string>();
            // 改成就统计（击杀修士 / 城镇委托）之前先确认：游戏也拿它判断成就
            var achChanges = numSigCount.Where(kv => SigMetricAchievement.ContainsKey(kv.Key) && (long)kv.Value.Value != GetSigMetricCount(sa, kv.Key)).ToList();
            if (achChanges.Count > 0 && MessageBox.Show(this,
                    "「亲手击杀修士」和「交付委托」这两项，游戏不是存在本命法宝里，而是直接读成就统计（累计击杀修士、累计完成城镇委托）。\n\n" +
                    "改大的话，游戏下次检查成就时可能顺带完成对应成就（如「杀伐初起」「血债累累」「有求必应」「四方奔走」），游戏连着 Steam 时也会同步成 Steam 成就。\n\n仍然要改吗？",
                    "会同时改成就统计", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            MsgPackNode mp = null;
            foreach (var kv in numSigCount.OrderBy(x => x.Key))
            {
                if (!SigMetricEditable(kv.Key)) continue;   // 名单人数、奇遇，不能直接改
                long old = GetSigMetricCount(sa, kv.Key);
                if ((long)kv.Value.Value == old) continue;
                long v = Math.Max(0, (long)kv.Value.Value - GetSigFixedCount(sa, kv.Key));   // 界面填的是总次数，存档里只改可改的那份
                int ach;
                if (SigMetricAchievement.TryGetValue(kv.Key, out ach))
                {
                    if (mp == null) mp = GetAchievementProgressNode(true);
                    if (mp == null) { MessageBox.Show(this, "存档里没找到成就统计，改不了这一项。", "提示"); return; }
                    var an = mp.GetMapValueByInt(ach);
                    if (an != null) an.SetIntValue(v); else SetIntKeyValue(mp, ach, MsgPackNode.CreateInt(v));
                    mp.MarkModified();
                }
                else
                {
                    var node = cn.GetMapValueByInt(kv.Key);
                    if (node != null) node.SetIntValue(v);
                    else SetIntKeyValue(cn, kv.Key, MsgPackNode.CreateInt(v));
                }
                SigArtifactInfo a; bool first;
                FindSigMetric(kv.Key, out a, out first);
                changes.Add(string.Format("{0}·{1}：{2} → {3} 次", a != null ? a.Name : "?", a != null ? (first ? a.G1Desc : a.G2Desc) : kv.Key.ToString(), old, (long)kv.Value.Value));
            }
            if (changes.Count == 0) { lblStatus.Text = "温养次数和存档里一样，没有要写的。"; return; }
            cn.MarkModified();
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshSignatureArtifactUI();
            lblStatus.Text = string.Format("✅ 已改 {0} 项温养次数，并写入 [{1}]：{2}", changes.Count, currentSlot.SlotName, string.Join("；", changes));
        }

        private void RefreshSignatureArtifactUI()
        {
            if (txtSigArt == null) return;
            var pm = GetPlayerModelNode();
            var sa = pm != null ? pm.GetMapValue("signature_artifact") : null;
            sigCountsInSave.Clear();
            sigFixedInSave.Clear();
            bool editable = false;
            if (sa != null && sa.Kind == MsgPackKind.Map)
            {
                var cnn = sa.GetMapValue("signature_nurture_counts");
                if (cnn != null && cnn.Kind == MsgPackKind.Map)
                {
                    editable = true;
                    foreach (var m in numSigCount.Keys) { sigFixedInSave[m] = GetSigFixedCount(sa, m); sigCountsInSave[m] = sigFixedInSave[m] + GetSigEditableCount(sa, m); }
                }
            }
            sigLoading = true;
            foreach (var kv in numSigCount)
            {
                long v; sigCountsInSave.TryGetValue(kv.Key, out v);
                long fx; sigFixedInSave.TryGetValue(kv.Key, out fx);
                kv.Value.Minimum = 0;
                if (v > kv.Value.Maximum) kv.Value.Maximum = v;
                if (fx > kv.Value.Maximum) kv.Value.Maximum = fx;
                kv.Value.Value = v;
                kv.Value.Minimum = Math.Min(fx, v);   // 别的来源的次数改不了，总数不能低于它
                kv.Value.Enabled = editable && SigMetricEditable(kv.Key);
            }
            sigLoading = false;
            foreach (var m in numSigCount.Keys) UpdateSigStageLabel(m);
            if (btnSigWrite != null) btnSigWrite.Enabled = editable;
            var idNode0 = sa != null && sa.Kind == MsgPackKind.Map ? sa.GetMapValue("signature_artifact_id") : null;
            int curId = idNode0 != null && idNode0.Kind != MsgPackKind.Nil ? idNode0.AsInt32(0) : 0;
            foreach (var kv in grpSigArt)
            {
                SigArtifactInfo a0; MiscDatabase.SigArtifacts.TryGetValue(kv.Key, out a0);
                kv.Value.Text = string.Format("{0}「{1}」{2}", a0.Name, a0.NurtureName, kv.Key == curId ? "　★ 当前本命法宝" : "");
                kv.Value.ForeColor = kv.Key == curId ? Color.FromArgb(160, 100, 20) : SystemColors.ControlText;
            }
            if (sa == null || sa.Kind != MsgPackKind.Map) { RefreshSigRefineList(null, new List<long>()); txtSigArt.Text = "这个存档里没有本命法宝数据（游戏版本较旧，或者还没进入结丹期）。"; return; }
            if (!editable) { RefreshSigRefineList(null, new List<long>()); txtSigArt.Text = SigOldSaveHint; return; }
            var sb = new StringBuilder();
            var idNode = sa.GetMapValue("signature_artifact_id");
            int aid = idNode != null && idNode.Kind != MsgPackKind.Nil ? idNode.AsInt32(0) : 0;
            SigArtifactInfo cur;
            MiscDatabase.SigArtifacts.TryGetValue(aid, out cur);
            if (aid <= 0)
                sb.AppendLine("当前本命法宝：还没选择（结丹期后去天雍·炼器坊找樊青萝，接支线「炉坊异动」；中途要在天雍拍卖会（每年 12 月）拍到定魄玄晶，最后找欧冶修修从四件里选一件）");
            else
                sb.AppendLine(string.Format("当前本命法宝：{0}（{1}）", cur != null ? cur.Name : "未知", aid));

            // 温养次数
            var counts = new Dictionary<int, long>();
            var cn = sa.GetMapValue("signature_nurture_counts");
            if (cn != null && cn.Kind == MsgPackKind.Map) foreach (var kv in cn.MapEntries) counts[kv.Key.AsInt32(0)] = kv.Value.AsInt64(0);
            Func<int, long> cnt = m => GetSigMetricCount(sa, m);
            sb.AppendLine();
            if (cur != null)
            {
                int realm = GetPlayerRealm();
                long cap1, cap2;
                long v1 = SigNurture.Bonus(cur.G1Stage1Count, cur.G1TotalCount, cur.G1Stage1Bonus, cur.G1Cap, cnt(cur.G1Metric), realm, out cap1);
                long v2 = SigNurture.Bonus(cur.G2Stage1Count, cur.G2TotalCount, cur.G2Stage1Bonus, cur.G2Cap, cnt(cur.G2Metric), realm, out cap2);
                sb.AppendLine(string.Format("温养「{0}」（{1}，和游戏界面「当前已增加」一致）：", cur.NurtureName, realm < SigNurture.CoreRealm ? "还没到结丹期，暂时不加" : realm < SigNurture.NascentRealm ? "结丹期只算第一段" : "元婴期，两段都算"));
                sb.AppendLine(string.Format("  · {0}：已累计 {1} 次 → {2} +{3} / {4}", cur.G1Desc, cnt(cur.G1Metric), GameDatabase.AttrName(cur.G1Attr), v1, cap1));
                sb.AppendLine(string.Format("  · {0}：已累计 {1} 次 → {2} +{3} / {4}", cur.G2Desc, cnt(cur.G2Metric), GameDatabase.AttrName(cur.G2Attr), v2, cap2));
            }
            else
                sb.AppendLine("温养次数：四件各两项，见下方，可以直接改。");

            // 祭炼
            Func<string, List<long>> ids = k => { var n = sa.GetMapValue(k); var l = new List<long>(); if (n != null && n.Kind == MsgPackKind.Array) foreach (var x in n.ArrayItems) l.Add(x.AsInt64(0)); return l; };
            var unlocked = ids("signature_refine_unlocked");
            var refined = ids("signature_refine_ids");
            RefreshSigRefineList(cur, refined);
            sb.AppendLine();
            if (cur != null)
            {
                sb.AppendLine("祭炼：");
                foreach (var r in MiscDatabase.SigRefines.Values.Where(x => x.ArtifactId == cur.Id).OrderBy(x => x.Id))
                {
                    string st = refined.Contains(r.Id) ? "✔ 已祭炼" : unlocked.Contains(r.Id) ? "◇ 已解锁" : "🔒 未解锁";
                    sb.AppendLine(string.Format("  {0}  {1}：{2}　（条件：{3}）", st, r.Name, r.Effect, r.Condition));
                }
            }
            else if (unlocked.Count + refined.Count > 0)
                sb.AppendLine(string.Format("祭炼：已解锁 {0} 条，已祭炼 {1} 条", unlocked.Count, refined.Count));
            else
                sb.AppendLine("祭炼：还没有解锁的条目");

            var cd = sa.GetMapValue("signature_change_cooldown_until_units");
            long cdv = cd != null ? cd.AsInt64(0) : 0;
            var bonds = ids("signature_nurture_bonds");
            sb.AppendLine();
            sb.AppendLine(string.Format("更换冷却：{0}　|　温养已结缘的人数：{1}", cdv > 0 ? "冷却中（游戏规则：更换后 36 个月内不能再换）" : "没有冷却", bonds.Count));
            txtSigArt.Text = sb.ToString();
        }

        private void RefreshSigRefineList(SigArtifactInfo cur, List<long> refined)
        {
            if (lvSigRefine == null) return;
            int realm = GetPlayerRealm();
            sigLoading = true;
            lvSigRefine.BeginUpdate();
            lvSigRefine.Items.Clear();
            if (cur != null)
                foreach (var r in MiscDatabase.SigRefines.Values.Where(x => x.ArtifactId == cur.Id).OrderBy(x => x.Id))
                {
                    bool have = refined.Contains(r.Id);
                    bool lockedByRealm = r.RequiredRealm > realm;
                    var it = new ListViewItem(r.Name) { Tag = r, Checked = have };
                    it.SubItems.Add(r.Effect.Replace("{0}", "?"));
                    it.SubItems.Add(r.Condition);
                    it.SubItems.Add(r.RequiredRealm > 0 ? RealmNameOf(r.RequiredRealm) : "—");
                    it.SubItems.Add(have ? "已获得" : lockedByRealm ? "境界不够，不能解锁" : "未获得");
                    if (lockedByRealm && !have) it.ForeColor = Color.Gray;
                    else if (have) it.ForeColor = Color.FromArgb(22, 120, 70);
                    lvSigRefine.Items.Add(it);
                }
            lvSigRefine.EndUpdate();
            sigLoading = false;
            lvSigRefine.Enabled = btnSigRefineWrite.Enabled = cur != null;
            if (cur == null) lblSigRefine.Text = "还没选本命法宝：先在游戏里选好一件，这里才会列出它的祭炼。";
        }

        private void WriteSigRefinesAndWrite()
        {
            if (currentSlot == null) return;
            var want = lvSigRefine.Items.Cast<ListViewItem>().Where(x => x.Checked).Select(x => (SigRefineInfo)x.Tag).ToList();
            var shown = lvSigRefine.Items.Cast<ListViewItem>().Select(x => ((SigRefineInfo)x.Tag).Id).ToList();
            ReloadIfDiskChanged();
            var pm = GetPlayerModelNode();
            var sa = pm != null ? pm.GetMapValue("signature_artifact") : null;
            if (sa == null || sa.Kind != MsgPackKind.Map) { MessageBox.Show(this, "这个存档里没有本命法宝数据。", "提示"); return; }
            var idNode = sa.GetMapValue("signature_artifact_id");
            if (idNode == null || idNode.Kind == MsgPackKind.Nil || idNode.AsInt32(0) <= 0) { MessageBox.Show(this, "还没选本命法宝。", "提示"); return; }
            int realm = GetPlayerRealm();
            var bad = want.Where(r => r.RequiredRealm > realm).ToList();
            if (bad.Count > 0) { MessageBox.Show(this, "这些祭炼要更高境界，不能解锁：" + string.Join("、", bad.Select(r => r.Name)), "提示"); return; }
            var list = sa.GetMapValue("signature_refine_ids");
            if (list == null || list.Kind != MsgPackKind.Array) { list = MsgPackNode.CreateArray(); sa.SetMapValue("signature_refine_ids", list); }
            var have = new List<long>(); foreach (var x in list.ArrayItems) have.Add(x.AsInt64(0));
            var add = want.Where(r => !have.Contains(r.Id)).ToList();
            var remove = have.Where(id => shown.Contains((int)id) && !want.Any(r => r.Id == id)).ToList();
            if (add.Count == 0 && remove.Count == 0) { lblStatus.Text = "祭炼和存档里一样，没有要写的。"; return; }
            if (remove.Count > 0 && MessageBox.Show(this, "要去掉这些已获得的祭炼吗？\n" + string.Join("、", remove.Select(id => MiscDatabase.SigRefines[(int)id].Name)) +
                    "\n\n（游戏里条件还满足的话，可能会再自动给回来）", "确认", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            list.ArrayItems.RemoveAll(x => remove.Contains(x.AsInt64(0)));
            foreach (var r in add) { var n = MsgPackNode.CreateInt(r.Id); n.Parent = list; list.ArrayItems.Add(n); }
            list.MarkModified();
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshSignatureArtifactUI();
            var parts = new List<string>();
            if (add.Count > 0) parts.Add("解锁 " + string.Join("、", add.Select(r => r.Name)));
            if (remove.Count > 0) parts.Add("去掉 " + string.Join("、", remove.Select(id => MiscDatabase.SigRefines[(int)id].Name)));
            lblStatus.Text = string.Format("✅ 已{0}，并写入 [{1}]。{2}", string.Join("；", parts), currentSlot.SlotName, add.Count > 0 ? "进游戏在本命法宝界面确认显示「已获得」。" : "");
        }

        private void RefreshArtifactList()
        {
            RefreshSignatureArtifactUI();
            if (lvArtifacts == null) return;
            long keep = selectedArtifactUid;
            lvArtifacts.BeginUpdate();
            lvArtifacts.Items.Clear();
            foreach (var m in EnumerateArtifactCells())
            {
                int iid = m.GetMapValue("item_id") != null ? m.GetMapValue("item_id").AsInt32(0) : 0;
                long uid = m.GetMapValue("uid") != null ? m.GetMapValue("uid").AsInt64(-1) : -1;
                bool crafted = m.GetMapValue("alchemy_crafted") != null && m.GetMapValue("alchemy_crafted").AsBool(false);
                int tier = m.GetMapValue("alchemy_tier_id") != null ? m.GetMapValue("alchemy_tier_id").AsInt32(0) : 0;
                long score = m.GetMapValue("alchemy_score") != null ? m.GetMapValue("alchemy_score").AsInt64(0) : 0;
                bool eq = m.GetMapValue("is_equipped") != null && m.GetMapValue("is_equipped").AsBool(false);
                ItemInfo info;
                GameDatabase.Items.TryGetValue(iid, out info);
                var affixes = m.GetMapValue("alchemy_affixes");
                string affText = "";
                if (affixes != null && affixes.Kind == MsgPackKind.Array && affixes.ArrayItems != null)
                    affText = string.Join(" / ", affixes.ArrayItems.Where(x => x.Kind == MsgPackKind.Map).Select(DescribeAffix));

                var lvi = new ListViewItem(info != null ? info.Name : ("法宝" + iid)) { Tag = uid };
                lvi.SubItems.Add(crafted ? (tier > 0 && tier < TierNames.Length ? TierNames[tier] : tier.ToString()) : "未炼制");
                lvi.SubItems.Add(crafted ? score.ToString() : "—");
                lvi.SubItems.Add(eq ? "是" : "");
                lvi.SubItems.Add(crafted ? affText : "（无词条）");
                if (!crafted) lvi.ForeColor = Color.Gray;
                lvArtifacts.Items.Add(lvi);
                if (uid == keep) lvi.Selected = true;
            }
            lvArtifacts.EndUpdate();
            if (lvArtifacts.SelectedItems.Count == 0)
            {
                selectedArtifactUid = -1;
                selectedArtifactAttrCount = selectedArtifactAffixCount = 0;
                lblArtTitle.Text = "请在左边选一件法宝";
                lblArtPending.Text = "";
                SetArtifactEditorEnabled(false);
            }
        }

        private void SelectArtifact(long uid)
        {
            var m = FindArtifactByUid(uid);
            if (m == null) return;
            selectedArtifactUid = uid;
            int iid = m.GetMapValue("item_id") != null ? m.GetMapValue("item_id").AsInt32(0) : 0;
            ItemInfo info;
            GameDatabase.Items.TryGetValue(iid, out info);
            bool crafted = m.GetMapValue("alchemy_crafted") != null && m.GetMapValue("alchemy_crafted").AsBool(false);
            int tier = m.GetMapValue("alchemy_tier_id") != null ? m.GetMapValue("alchemy_tier_id").AsInt32(0) : 0;
            long score = m.GetMapValue("alchemy_score") != null ? m.GetMapValue("alchemy_score").AsInt64(0) : 0;

            lblArtTitle.Text = string.Format("{0}  {1}", info != null ? info.Name : ("法宝" + iid),
                crafted ? string.Format("（{0}，评分 {1}）", tier > 0 && tier < TierNames.Length ? TierNames[tier] : tier.ToString(), score) : "（未炼制，没有词条）");

            // 主属性
            var attrs = m.GetMapValue("alchemy_attrs");
            selectedArtifactAttrCount = 0;
            if (attrs != null && attrs.Kind == MsgPackKind.Array && attrs.ArrayItems != null)
            {
                foreach (var pair in attrs.ArrayItems)
                {
                    if (selectedArtifactAttrCount >= 3) break;
                    if (pair.Kind != MsgPackKind.Array || pair.ArrayItems == null || pair.ArrayItems.Count < 2) continue;
                    int i = selectedArtifactAttrCount++;
                    lblArtAttr[i].Text = GameDatabase.AttrName(pair.ArrayItems[0].AsInt32(0)) + "：";
                    numArtAttr[i].Value = (decimal)Math.Max(0, Math.Min(999999, pair.ArrayItems[1].AsDouble(0)));
                }
            }

            // 词条
            var affixes = m.GetMapValue("alchemy_affixes");
            selectedArtifactAffixCount = 0;
            for (int i = 0; i < MaxArtifactAffixes; i++) { cmbArtAffix[i].SelectedIndex = -1; numArtAffix[i].Value = 0; lblArtAffixRange[i].Text = ""; }
            if (affixes != null && affixes.Kind == MsgPackKind.Array && affixes.ArrayItems != null)
            {
                foreach (var af in affixes.ArrayItems.Where(x => x.Kind == MsgPackKind.Map).OrderBy(x => x.GetMapValue("slot_index") != null ? x.GetMapValue("slot_index").AsInt32(0) : 0))
                {
                    if (selectedArtifactAffixCount >= MaxArtifactAffixes) break;
                    int i = selectedArtifactAffixCount++;
                    int cid = af.GetMapValue("config_id") != null ? af.GetMapValue("config_id").AsInt32(0) : 0;
                    AffixInfo a;
                    if (GameDatabase.Affixes.TryGetValue(cid, out a)) cmbArtAffix[i].SelectedItem = a;
                    double v = af.GetMapValue("value") != null ? af.GetMapValue("value").AsDouble(0) : 0;
                    numArtAffix[i].Value = (decimal)Math.Round(Math.Max(-9999, Math.Min(9999, v)), 2);
                    UpdateAffixRangeLabel(i);
                }
            }

            var pending = m.GetMapValue("pending_alchemy_affixes");
            int pendingCount = (pending != null && pending.Kind == MsgPackKind.Array && pending.ArrayItems != null) ? pending.ArrayItems.Count : 0;
            lblArtPending.Text = pendingCount > 0
                ? string.Format("这件法宝有 {0} 条洗练后还没确认的词条：{1}", pendingCount, string.Join(" / ", pending.ArrayItems.Where(x => x.Kind == MsgPackKind.Map).Select(DescribeAffix)))
                : "";
            chkArtClearPending.Visible = pendingCount > 0;

            SetArtifactEditorEnabled(crafted);
            if (cmbArtTier != null) cmbArtTier.SelectedIndex = crafted && tier >= 1 && tier <= cmbArtTier.Items.Count ? tier - 1 : -1;
        }

        private void ApplyArtifactEdits()
        {
            if (currentSlot == null || selectedArtifactUid < 0) { MessageBox.Show(this, "请先在左边选一件法宝。", "提示"); return; }

            // 先在界面上检查
            var chosen = new AffixInfo[MaxArtifactAffixes];
            for (int i = 0; i < selectedArtifactAffixCount; i++)
            {
                chosen[i] = cmbArtAffix[i].SelectedItem as AffixInfo;
                if (chosen[i] == null) { MessageBox.Show(this, string.Format("词条 {0} 没有选择。", i + 1), "提示"); return; }
                double v = (double)numArtAffix[i].Value;
                if (!chkArtAllowOutOfRange.Checked && (v < chosen[i].Min - 1e-6 || v > chosen[i].Max + 1e-6))
                {
                    MessageBox.Show(this, string.Format("词条 {0} 的数值 {1} 超出了这个词条的正常范围（{2} ~ {3}）。\n要么改数值，要么勾选\"允许数值超出游戏正常范围\"。",
                        i + 1, v, chosen[i].Min, chosen[i].Max), "超出范围");
                    return;
                }
            }

            long uid = selectedArtifactUid;
            ReloadIfDiskChanged();
            var m = FindArtifactByUid(uid);
            if (m == null) { MessageBox.Show(this, "在最新的存档里找不到这件法宝了，请刷新后再试。", "提示"); RefreshArtifactList(); return; }

            // 主属性
            var attrs = m.GetMapValue("alchemy_attrs");
            if (attrs != null && attrs.Kind == MsgPackKind.Array && attrs.ArrayItems != null)
            {
                int i = 0;
                foreach (var pair in attrs.ArrayItems)
                {
                    if (i >= selectedArtifactAttrCount) break;
                    if (pair.Kind != MsgPackKind.Array || pair.ArrayItems == null || pair.ArrayItems.Count < 2) continue;
                    long nv = (long)numArtAttr[i].Value;
                    var valNode = pair.ArrayItems[1];
                    if (valNode.Kind == MsgPackKind.Float || valNode.Kind == MsgPackKind.Double)
                    {
                        if (Math.Abs(valNode.FloatVal - nv) > 1e-6) { valNode.FloatVal = nv; valNode.MarkModified(); }
                    }
                    else if (valNode.AsInt64(long.MinValue) != nv) valNode.SetIntValue(nv);
                    i++;
                }
            }

            // 词条
            var affixes = m.GetMapValue("alchemy_affixes");
            if (affixes != null && affixes.Kind == MsgPackKind.Array && affixes.ArrayItems != null)
            {
                var ordered = affixes.ArrayItems.Where(x => x.Kind == MsgPackKind.Map)
                    .OrderBy(x => x.GetMapValue("slot_index") != null ? x.GetMapValue("slot_index").AsInt32(0) : 0).ToList();
                for (int i = 0; i < ordered.Count && i < selectedArtifactAffixCount; i++)
                {
                    var af = ordered[i];
                    var cidNode = af.GetMapValue("config_id");
                    if (cidNode == null || cidNode.AsInt32(0) != chosen[i].Id)
                    {
                        if (cidNode != null) cidNode.SetIntValue(chosen[i].Id);
                        else af.SetMapValue("config_id", MsgPackNode.CreateInt(chosen[i].Id));
                    }
                    float nv = (float)numArtAffix[i].Value;
                    var vNode = af.GetMapValue("value");
                    if (vNode == null || Math.Abs(vNode.AsDouble(0) - nv) > 0.0001)
                        af.SetMapValue("value", MsgPackNode.CreateFloat(nv));
                }
            }

            // 洗练后未确认的词条
            var pending = m.GetMapValue("pending_alchemy_affixes");
            if (chkArtClearPending.Visible && chkArtClearPending.Checked && pending != null && pending.Kind == MsgPackKind.Array && pending.ArrayItems != null && pending.ArrayItems.Count > 0)
            {
                pending.ArrayItems.Clear();
                pending.MarkModified();
            }

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshArtifactList();
            SelectArtifact(uid);
            lblStatus.Text = string.Format("✅ 已写入法宝【{0}】的属性和词条到 [{1}]。", lblArtTitle.Text.Split(' ')[0], currentSlot.SlotName);
        }

        // =========================================================================
        // 8.7 其他功能
        // =========================================================================
        private static MsgPackNode CreateNil() { return new MsgPackNode { Kind = MsgPackKind.Nil, IsModified = true }; }

        // 设置整数键的 Map 值（没有就新增）
        private static void SetIntKeyValue(MsgPackNode map, long key, MsgPackNode val)
        {
            for (int i = 0; i < map.MapEntries.Count; i++)
            {
                var k = map.MapEntries[i].Key;
                if ((k.Kind == MsgPackKind.Int || k.Kind == MsgPackKind.UInt) && k.AsInt64(long.MinValue) == key)
                {
                    val.Parent = map;
                    map.MapEntries[i] = new KeyValuePair<MsgPackNode, MsgPackNode>(k, val);
                    map.MarkModified();
                    return;
                }
            }
            var kn = MsgPackNode.CreateInt(key);
            kn.Parent = map; val.Parent = map;
            map.MapEntries.Add(new KeyValuePair<MsgPackNode, MsgPackNode>(kn, val));
            map.MarkModified();
        }

        // ---------------- 通用属性加成 ----------------
        // 返回：基础, 成长, 真实永久加成合计, 本工具加成合计
        private double[] GetAttrBreakdown(int attrId)
        {
            var r = new double[4];
            var c = GetCombatNode();
            if (c == null) return null;
            var b = c.GetMapValue("base_attrs");
            var g = c.GetMapValue("growth_attrs");
            var bv = b != null ? b.GetMapValueByInt(attrId) : null;
            var gv = g != null ? g.GetMapValueByInt(attrId) : null;
            r[0] = bv != null ? bv.AsDouble(0) : 0;
            r[1] = gv != null ? gv.AsDouble(0) : 0;
            var pa = c.GetMapValue("permanent_attrs");
            var list = pa != null ? pa.GetMapValueByInt(attrId) : null;
            if (list != null && list.Kind == MsgPackKind.Array && list.ArrayItems != null)
            {
                foreach (var e in list.ArrayItems)
                {
                    if (e.Kind != MsgPackKind.Array || e.ArrayItems == null || e.ArrayItems.Count < 5) continue;
                    double v = e.ArrayItems[4].AsDouble(0);
                    if (IsEditorModifier(e)) r[3] += v; else r[2] += v;
                }
            }
            return r;
        }

        // 把某个属性的"存档修改器"加成设成 value（0 = 删除）。返回是否成功（不写盘）
        private bool SetEditorAttrModifier(int attrId, double value)
        {
            var c = GetCombatNode();
            if (c == null) return false;
            var pa = c.GetMapValue("permanent_attrs");
            if (pa == null || pa.Kind != MsgPackKind.Map) return false;
            var list = pa.GetMapValueByInt(attrId);
            if (list == null || list.Kind != MsgPackKind.Array)
            {
                list = MsgPackNode.CreateArray();
                SetIntKeyValue(pa, attrId, list);
            }
            list.ArrayItems.RemoveAll(IsEditorModifier);
            if (Math.Abs(value) > 1e-7)
            {
                var entry = MsgPackNode.CreateArray(new List<MsgPackNode>
                {
                    MsgPackNode.CreateInt(5),
                    MsgPackNode.CreateString("item:220004"),
                    MsgPackNode.CreateString("item:0:" + Guid.NewGuid().ToString("N")),
                    MsgPackNode.CreateInt(attrId),
                    MsgPackNode.CreateFloat((float)value),
                    MsgPackNode.CreateInt(DateTime.Now.Ticks),
                    MsgPackNode.CreateString(EditorModifierName)
                });
                entry.Parent = list;
                list.ArrayItems.Add(entry);
            }
            list.MarkModified();
            return true;
        }

        private static readonly HashSet<int> PercentAttrs = new HashSet<int> { 11, 12, 13, 101, 102, 103, 104, 108, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 51, 52, 53, 54, 55 };

        private ListView lvAttrs;
        private NumericUpDown numAttrMod;
        private Label lblAttrHint;
        private NumericUpDown numEnergy;
        private Label lblEnergyInfo;

        private void BuildAttrTab(TabPage tab)
        {
            var pnl = new Panel { Dock = DockStyle.Fill, Padding = new Padding(10) };
            var top = new Label
            {
                Dock = DockStyle.Top, Height = 44, ForeColor = Color.FromArgb(45, 75, 110),
                Text = "每个属性 = 基础 + 成长 + 永久加成（吃果子、丹药、突破材料等）+ 本工具加成。这里只增删一条显示名为\"存档修改器\"的加成，不动你真实获得的加成。\r\n" +
                       "百分比类属性（暴击率、暴击伤害、伤害加成等）用小数表示：0.1 = 10%。道途、天赋、装备等加成由游戏实时计算，不在这里。"
            };
            lvAttrs = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            foreach (var col in new[] { "属性", "ID", "基础", "成长", "永久加成", "本工具加成", "合计" }) lvAttrs.Columns.Add(col, col == "属性" ? 130 : 95);
            lvAttrs.SelectedIndexChanged += (s, e) =>
            {
                if (lvAttrs.SelectedItems.Count == 0) return;
                int id = (int)lvAttrs.SelectedItems[0].Tag;
                var b = GetAttrBreakdown(id);
                if (b != null) numAttrMod.Value = (decimal)Math.Max(-99999, Math.Min(99999, Math.Round(b[3], 3)));
                lblAttrHint.Text = PercentAttrs.Contains(id) ? "这是百分比属性：0.1 = 10%" : "";
            };

            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 232 };
            var lblMod = new Label { Text = "选中属性的本工具加成：", Location = new Point(2, 14), AutoSize = true };
            numAttrMod = new NumericUpDown { Location = new Point(160, 10), Width = 110, DecimalPlaces = 3, Increment = 1, Minimum = -99999, Maximum = 99999 };
            var btnMod = new Button { Text = "写入加成", Location = new Point(280, 7), Size = new Size(120, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnMod.Click += (s, e) => SetSelectedAttrModAndWrite();
            var btnClear = new Button { Text = "清除全部本工具加成", Location = new Point(408, 7), Size = new Size(150, 30) };
            btnClear.Click += (s, e) => ClearAllEditorAttrModsAndWrite();
            lblAttrHint = new Label { Location = new Point(570, 14), AutoSize = true, ForeColor = Color.FromArgb(150, 90, 20) };

            var lblEn = new Label { Text = "当前精力：", Location = new Point(2, 58), AutoSize = true };
            numEnergy = new NumericUpDown { Location = new Point(160, 54), Width = 110, Minimum = 0, Maximum = 99999 };
            var btnEn = new Button { Text = "写入精力", Location = new Point(280, 51), Size = new Size(120, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnEn.Click += (s, e) => SetEnergyAndWrite();
            lblEnergyInfo = new Label { Location = new Point(408, 58), AutoSize = true, ForeColor = Color.FromArgb(45, 75, 110) };
            bottom.Controls.AddRange(new Control[] { lblMod, numAttrMod, btnMod, btnClear, lblAttrHint, lblEn, numEnergy, btnEn, lblEnergyInfo });

            // 主角修为：本层修为（cultivate_exp）和储备修为（cultivate_reserve_exp）。不改境界本身，突破仍在游戏里做
            var lblCult = new Label { Text = "本层修为：", Location = new Point(2, 102), AutoSize = true };
            numCultExp = new NumericUpDown { Location = new Point(160, 98), Width = 110, Minimum = 0, Maximum = 99999999 };
            lblCultMax = new Label { Location = new Point(276, 102), AutoSize = true, ForeColor = Color.FromArgb(45, 75, 110) };
            var lblRes = new Label { Text = "储备修为：", Location = new Point(400, 102), AutoSize = true };
            numCultReserve = new NumericUpDown { Location = new Point(470, 98), Width = 110, Minimum = 0, Maximum = 99999999 };
            var btnCult = new Button { Text = "写入修为", Location = new Point(590, 95), Size = new Size(100, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnCult.Click += (s, e) => SetCultivationAndWrite();
            var btnCultFull = new Button { Text = "本层填满", Location = new Point(696, 95), Size = new Size(90, 30) };
            btnCultFull.Click += (s, e) => { if (cultLayerExp > 0) numCultExp.Value = Math.Min(numCultExp.Maximum, cultLayerExp); };
            lblCultInfo = new Label { Location = new Point(2, 128), AutoSize = true, ForeColor = Color.FromArgb(150, 90, 20) };

            // 魂幡：当前魂数（soul_banner.current_soul_count），上限按已学的魂幡道途节点算
            var lblSoul = new Label { Text = "魂幡灵魂数：", Location = new Point(2, 156), AutoSize = true };
            numSoul = new NumericUpDown { Location = new Point(160, 152), Width = 110, Minimum = 0, Maximum = 9999 };
            var btnSoul = new Button { Text = "写入魂数", Location = new Point(280, 149), Size = new Size(120, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnSoul.Click += (s, e) => SetSoulCountAndWrite();
            var btnSoulFull = new Button { Text = "填满", Location = new Point(408, 149), Size = new Size(70, 30) };
            btnSoulFull.Click += (s, e) => { int cap = SoulBannerCap(); if (cap > 0) numSoul.Value = Math.Min(numSoul.Maximum, cap); };
            lblSoulInfo = new Label { Location = new Point(486, 156), AutoSize = true, ForeColor = Color.FromArgb(45, 75, 110) };
            bottom.Controls.AddRange(new Control[] { lblCult, numCultExp, lblCultMax, lblRes, numCultReserve, btnCult, btnCultFull, lblCultInfo, lblSoul, numSoul, btnSoul, btnSoulFull, lblSoulInfo });

            // 主角境界：只改 cultivate_layer_id，属性/寿元不动。游戏读档时只有层数为 0 的新档才会按层重算属性（GameWorldModel.AfterDeserialize）
            var lblPLayer = new Label { Text = "主角境界：", Location = new Point(2, 200), AutoSize = true };
            cmbPlayerLayer = new ComboBox { Location = new Point(160, 196), Width = 200, DropDownStyle = ComboBoxStyle.DropDownList, MaxDropDownItems = 20 };
            foreach (var li in MiscDatabase.Layers) cmbPlayerLayer.Items.Add(li);
            var btnPLayer = new Button { Text = "只改境界（属性不变）", Location = new Point(370, 193), Size = new Size(170, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnPLayer.Click += (s, e) => SetPlayerLayerAndWrite();
            lblPLayerInfo = new Label { Location = new Point(548, 200), AutoSize = true, ForeColor = Color.FromArgb(45, 75, 110) };
            bottom.Controls.AddRange(new Control[] { lblPLayer, cmbPlayerLayer, btnPLayer, lblPLayerInfo });

            pnl.Controls.Add(lvAttrs);
            pnl.Controls.Add(bottom);
            pnl.Controls.Add(top);
            tab.Controls.Add(pnl);
        }

        // ---------------- 主角修为 / 魂幡 ----------------
        private NumericUpDown numCultExp, numCultReserve, numSoul;
        private Label lblCultMax, lblCultInfo, lblSoulInfo, lblPLayerInfo;
        private ComboBox cmbPlayerLayer;
        private long cultLayerExp = 0;   // 当前层要的修为

        private void RefreshCultivationUI()
        {
            if (numCultExp == null) return;
            var c = GetCombatNode();
            int layer = c != null && c.GetMapValue("cultivate_layer_id") != null ? c.GetMapValue("cultivate_layer_id").AsInt32(0) : 0;
            var li = MiscDatabase.Layers.FirstOrDefault(x => x.Id == layer);
            long exp = c != null && c.GetMapValue("cultivate_exp") != null ? c.GetMapValue("cultivate_exp").AsInt64(0) : 0;
            var rn = c != null ? c.GetMapValue("cultivate_reserve_exp") : null;
            long res = rn != null ? rn.AsInt64(0) : 0;
            cultLayerExp = li != null ? li.PlayerExp : 0;
            numCultExp.Value = Math.Max(0, Math.Min(numCultExp.Maximum, exp));
            numCultReserve.Value = Math.Max(0, Math.Min(numCultReserve.Maximum, res));
            numCultReserve.Enabled = rn != null;
            lblCultMax.Text = cultLayerExp > 0 ? "/ " + cultLayerExp.ToString("N0") : "";
            bool blocked = c != null && c.GetMapValue("realm_breakthrough_blocked") != null && c.GetMapValue("realm_breakthrough_blocked").AsBool(false);
            string next = "";
            var nl = li != null ? MiscDatabase.Layers.Where(x => x.Id > li.Id).OrderBy(x => x.Id).FirstOrDefault() : null;
            if (nl != null && nl.Realm != li.Realm && !nl.IsOpen) next = "下一个大境界【" + RealmNameOf(nl.Realm) + "】游戏还没开放，修为满了也突破不了。";
            else if (nl != null && nl.Realm != li.Realm && blocked) next = "修为已满，要突破到【" + RealmNameOf(nl.Realm) + "】（突破不了的话，可以用下面的“只改境界”直接跳过）。";
            lblCultInfo.Text = c == null ? "" : string.Format("当前 {0}。只改修为数值，突破还在游戏里做。{1}",
                li != null ? li.Name : "第 " + layer + " 层", next);
            if (cmbPlayerLayer != null)
            {
                cmbPlayerLayer.Enabled = c != null && c.GetMapValue("cultivate_layer_id") != null;
                cmbPlayerLayer.SelectedItem = li;
                lblPLayerInfo.Text = c == null ? "" : "属性、寿元保持现在的值，不按新境界重算。";
            }

            var sb = GetPlayerModelNode() != null ? GetPlayerModelNode().GetMapValue("soul_banner") : null;
            bool hasSoul = sb != null && sb.Kind == MsgPackKind.Map;
            int cap = SoulBannerCap();
            numSoul.Enabled = hasSoul && cap > 0;
            numSoul.Value = hasSoul && sb.GetMapValue("current_soul_count") != null ? Math.Max(0, Math.Min(numSoul.Maximum, sb.GetMapValue("current_soul_count").AsInt64(0))) : 0;
            lblSoulInfo.Text = !hasSoul ? "存档里没有魂幡数据。" : cap <= 0 ? "还没学道途【魂幡初祭】，没有魂幡。" : "魂幡容量 " + cap + "（按已学的魂幡道途节点算）";
        }

        // 魂幡容量 = 已学道途节点里的基础容量 + 追加容量；没学魂幡节点时为 0
        private int SoulBannerCap()
        {
            var pm = GetPlayerModelNode();
            var tp = pm != null ? pm.GetMapValue("talent_path") : null;
            var learned = tp != null ? tp.GetMapValue("talent_path_learned_nodes") : null;
            if (learned == null || learned.Kind != MsgPackKind.Array) return 0;
            int cap = 0;
            foreach (var x in learned.ArrayItems) { int v; if (MiscDatabase.SoulCapNodes.TryGetValue(x.AsInt32(0), out v)) cap += v; }
            return cap;
        }

        private void SetCultivationAndWrite()
        {
            if (currentSlot == null) return;
            long exp = (long)numCultExp.Value, res = (long)numCultReserve.Value;
            if (cultLayerExp > 0 && exp > cultLayerExp &&
                MessageBox.Show(this, string.Format("本层修为填了 {0:N0}，超过这一层要的 {1:N0}。\n游戏一般只会存到满，多出来的可能被截掉。\n\n还是要写入吗？", exp, cultLayerExp),
                    "修为超过本层", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            ReloadIfDiskChanged();
            var c = GetCombatNode();
            var en = c != null ? c.GetMapValue("cultivate_exp") : null;
            if (en == null) { MessageBox.Show(this, "存档里没找到修为数据。", "错误"); return; }
            if (en.AsInt64(-1) != exp) en.SetIntValue(exp);
            var rn = c.GetMapValue("cultivate_reserve_exp");
            if (rn != null && rn.AsInt64(-1) != res) rn.SetIntValue(res);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把本层修为改为 {0:N0}{1}，并写入 [{2}]。", exp, rn != null ? "、储备修为 " + res.ToString("N0") : "", currentSlot.SlotName);
        }

        // 只改主角境界：写 cultivate_layer_id，本层修为清零，解除突破卡住标记；base_attrs（含寿元）一概不动。
        // 游戏只在 ApplyLayerBaseAttrs 里按层覆盖属性，它只在突破 / 自动升层 / 新档初始化时调用，读档不会调用。
        // 正常突破会发的天道点、灵根点、选配材料属性这里都不发。
        private void SetPlayerLayerAndWrite()
        {
            if (currentSlot == null) return;
            var li = cmbPlayerLayer.SelectedItem as LayerInfo;
            if (li == null) { MessageBox.Show(this, "请选择境界。", "提示"); return; }
            var c0 = GetCombatNode();
            var ln0 = c0 != null ? c0.GetMapValue("cultivate_layer_id") : null;
            if (ln0 == null) { MessageBox.Show(this, "存档里没找到主角境界数据。", "错误"); return; }
            int cur = ln0.AsInt32(0);
            var cl = MiscDatabase.Layers.FirstOrDefault(x => x.Id == cur);
            string curName = cl != null ? cl.Name : "第 " + cur + " 层";
            if (cur == li.Id) { lblStatus.Text = "主角已经是【" + li.Name + "】，不用改。"; return; }
            if (!li.IsOpen && MessageBox.Show(this,
                    string.Format("【{0}】在当前游戏版本里还没开放（游戏目前最高开放到 {1}）。\n设成没开放的境界，游戏里可能显示异常或卡住。\n\n确定还要继续吗？",
                        li.Name, MiscDatabase.Layers.Where(x => x.IsOpen).Select(x => x.Name).LastOrDefault() ?? "?"),
                    "境界未开放", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
            string down = li.Id < cur ? "\n· 这是往低处改：以后在游戏里升层时，属性会按低境界那一层的表重算，会掉属性。" : "";
            string msg = string.Format(
                "把主角境界从【{0}】改成【{1}】。\n\n" +
                "· 属性、寿元保持现在的值，不会按新境界重算；\n" +
                "· 正常突破会给的天道点、灵根点、突破材料加成都不会给；\n" +
                "· 本层修为清零，“需要突破”的卡住标记会解除；\n" +
                "· 以后在游戏里正常升一层时，属性会按那一层的表重新算（游戏本身的规则）；\n" +
                "· 剧情里等“突破”事件的任务不会因为这次修改而推进。{2}\n\n确定写入吗？（写入前会自动备份）",
                curName, li.Name, down);
            if (MessageBox.Show(this, msg, "只改境界", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            ReloadIfDiskChanged();
            var c = GetCombatNode();
            var ln = c != null ? c.GetMapValue("cultivate_layer_id") : null;
            if (ln == null) { MessageBox.Show(this, "存档里没找到主角境界数据。", "错误"); return; }
            ln.SetIntValue(li.Id);
            var ex = c.GetMapValue("cultivate_exp");
            if (ex != null && ex.AsInt64(0) != 0) ex.SetIntValue(0);
            foreach (var k in new[] { "realm_breakthrough_blocked", "phase_breakthrough_blocked" })
            {
                var b = c.GetMapValue(k);
                if (b != null && b.AsBool(false)) b.SetBoolValue(false);
            }
            var pend = c.GetMapValue("pending_realm_breakthrough_context");
            if (pend != null && pend.Kind != MsgPackKind.Nil) c.SetMapValue("pending_realm_breakthrough_context", CreateNil());
            if (!WriteCurrentSaveImmediately(false)) return;
            bool metaOk = UpdateMetaRealm(currentSlot.MetaPath, li);
            currentSlot.RealmText = li.Name;
            RefreshCurrentSlotText();
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把主角境界从【{0}】改为【{1}】（属性不变），并写入 [{2}]{3}。", curName, li.Name, currentSlot.SlotName, metaOk ? "（含读档列表显示）" : "");
        }

        private void SetSoulCountAndWrite()
        {
            if (currentSlot == null) return;
            long v = (long)numSoul.Value;
            int cap = SoulBannerCap();
            if (cap > 0 && v > cap &&
                MessageBox.Show(this, string.Format("填了 {0}，超过魂幡容量 {1}。游戏读档后可能会截到 {1}。\n\n还是要写入吗？", v, cap), "超过容量", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            ReloadIfDiskChanged();
            var pm = GetPlayerModelNode();
            var sb = pm != null ? pm.GetMapValue("soul_banner") : null;
            var n = sb != null && sb.Kind == MsgPackKind.Map ? sb.GetMapValue("current_soul_count") : null;
            if (n == null) { MessageBox.Show(this, "存档里没找到魂幡数据。", "错误"); return; }
            if (n.AsInt64(-1) != v) n.SetIntValue(v);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把魂幡灵魂数改为 {0}，并写入 [{1}]。", v, currentSlot.SlotName);
        }

        private void RefreshAttrTab()
        {
            if (lvAttrs == null) return;
            RefreshCultivationUI();
            int keep = lvAttrs.SelectedItems.Count > 0 ? (int)lvAttrs.SelectedItems[0].Tag : -1;
            lvAttrs.BeginUpdate();
            lvAttrs.Items.Clear();
            var c = GetCombatNode();
            var ids = new SortedSet<int>();
            if (c != null)
            {
                foreach (var name in new[] { "base_attrs", "permanent_attrs" })
                {
                    var m = c.GetMapValue(name);
                    if (m != null && m.Kind == MsgPackKind.Map)
                        foreach (var kv in m.MapEntries) ids.Add(kv.Key.AsInt32(0));
                }
            }
            foreach (var id in ids)
            {
                if (id == 200 || id == 201) continue; // 精力单独处理
                var b = GetAttrBreakdown(id);
                if (b == null) continue;
                var lvi = new ListViewItem(GameDatabase.AttrName(id)) { Tag = id };
                lvi.SubItems.Add(id.ToString());
                foreach (var v in new[] { b[0], b[1], b[2], b[3], b[0] + b[1] + b[2] + b[3] }) lvi.SubItems.Add(v.ToString("0.###"));
                if (Math.Abs(b[3]) > 1e-7) lvi.BackColor = Color.FromArgb(225, 248, 230);
                lvAttrs.Items.Add(lvi);
                if (id == keep) lvi.Selected = true;
            }
            lvAttrs.EndUpdate();

            var cur = GetAttrBreakdown(200);
            var max = GetAttrBreakdown(201);
            if (cur != null)
            {
                numEnergy.Value = (decimal)Math.Max(0, Math.Min(99999, Math.Round(cur[0])));
                double maxTotal = max != null ? max[0] + max[1] + max[2] + max[3] : 0;
                lblEnergyInfo.Text = string.Format("精力上限（基础+加成）约 {0:0}", maxTotal);
            }
        }

        private void SetSelectedAttrModAndWrite()
        {
            if (currentSlot == null || lvAttrs.SelectedItems.Count == 0) { MessageBox.Show(this, "请先在列表里选一个属性。", "提示"); return; }
            int id = (int)lvAttrs.SelectedItems[0].Tag;
            double v = (double)numAttrMod.Value;
            ReloadIfDiskChanged();
            if (!SetEditorAttrModifier(id, v)) { MessageBox.Show(this, "存档里没找到属性数据。", "错误"); return; }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把【{0}】的本工具加成设为 {1}，并写入 [{2}]。", GameDatabase.AttrName(id), v, currentSlot.SlotName);
        }

        private void ClearAllEditorAttrModsAndWrite()
        {
            if (currentSlot == null) return;
            if (MessageBox.Show(this, "确定要清除所有属性上的\"存档修改器\"加成吗？（包括魅力）", "确认", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            ReloadIfDiskChanged();
            var c = GetCombatNode();
            var pa = c != null ? c.GetMapValue("permanent_attrs") : null;
            int removed = 0;
            if (pa != null && pa.Kind == MsgPackKind.Map)
                foreach (var kv in pa.MapEntries)
                    if (kv.Value.Kind == MsgPackKind.Array && kv.Value.ArrayItems != null)
                    {
                        int n = kv.Value.ArrayItems.RemoveAll(IsEditorModifier);
                        if (n > 0) { removed += n; kv.Value.MarkModified(); }
                    }
            if (removed == 0) { lblStatus.Text = "没有需要清除的本工具加成。"; return; }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已清除 {0} 条本工具加成，并写入 [{1}]。", removed, currentSlot.SlotName);
        }

        private void SetEnergyAndWrite()
        {
            if (currentSlot == null) return;
            double v = (double)numEnergy.Value;
            ReloadIfDiskChanged();
            var c = GetCombatNode();
            var b = c != null ? c.GetMapValue("base_attrs") : null;
            var node = b != null ? b.GetMapValueByInt(200) : null;
            if (node == null) { MessageBox.Show(this, "存档里没找到精力数据。", "错误"); return; }
            if (node.Kind == MsgPackKind.Float || node.Kind == MsgPackKind.Double) { node.FloatVal = v; node.MarkModified(); }
            else node.SetIntValue((long)v);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把当前精力改为 {0}，并写入 [{1}]。", v, currentSlot.SlotName);
        }

        // ---------------- 声望 / 货币 / 迷雾 / 炼丹 ----------------
        private ListView lvRep;
        private NumericUpDown numRep;
        private ComboBox cmbPillLevel;
        private ComboBox cmbFurnace;
        private Label lblPillInfo;
        private Label lblFogInfo;
        private ComboBox cmbForgeLevel;
        private NumericUpDown numForgePoints;
        private CheckedListBox clbForgeTalents;
        private Label lblForgeInfo;

        private MsgPackNode GetForgeNode()
        {
            var pm = GetPlayerModelNode();
            var a = pm != null ? pm.GetMapValue("alchemy") : null;
            return (a != null && a.Kind == MsgPackKind.Map) ? a : null;
        }

        private void RefreshForgeUI()
        {
            if (cmbForgeLevel == null) return;
            var a = GetForgeNode();
            if (a == null) { lblForgeInfo.Text = "存档里没找到炼器数据。"; return; }
            int lv = a.GetMapValue("alchemy_level") != null ? a.GetMapValue("alchemy_level").AsInt32(1) : 1;
            long exp = a.GetMapValue("alchemy_exp") != null ? a.GetMapValue("alchemy_exp").AsInt64(0) : 0;
            long pts = a.GetMapValue("alchemy_talent_points") != null ? a.GetMapValue("alchemy_talent_points").AsInt64(0) : 0;
            var fl = MiscDatabase.ForgeLevels.FirstOrDefault(x => x.Level == lv);
            if (fl != null) cmbForgeLevel.SelectedItem = fl;
            numForgePoints.Value = Math.Max(0, Math.Min(99999, pts));
            var learned = new HashSet<long>();
            var ln = a.GetMapValue("alchemy_learned_talents");
            if (ln != null && ln.Kind == MsgPackKind.Array) foreach (var x in ln.ArrayItems) learned.Add(x.AsInt64(0));
            for (int i = 0; i < clbForgeTalents.Items.Count; i++)
                clbForgeTalents.SetItemChecked(i, learned.Contains(((ForgeTalentInfo)clbForgeTalents.Items[i]).Id));
            lblForgeInfo.Text = string.Format("当前：{0} 级（经验 {1}），天赋点 {2}，已学天赋 {3} 个。", lv, exp, pts, learned.Count);
        }

        private void SetForgeAndWrite()
        {
            if (currentSlot == null) return;
            var fl = cmbForgeLevel.SelectedItem as ForgeLevelInfo;
            if (fl == null) return;
            long pts = (long)numForgePoints.Value;
            var learnedIds = new List<int>();
            for (int i = 0; i < clbForgeTalents.Items.Count; i++)
                if (clbForgeTalents.GetItemChecked(i)) learnedIds.Add(((ForgeTalentInfo)clbForgeTalents.Items[i]).Id);
            ReloadIfDiskChanged();
            var a = GetForgeNode();
            if (a == null) { MessageBox.Show(this, "存档里没找到炼器数据。", "错误"); return; }

            var lvNode = a.GetMapValue("alchemy_level");
            int oldLv = lvNode != null ? lvNode.AsInt32(1) : 1;
            if (oldLv != fl.Level)
            {
                if (lvNode != null) lvNode.SetIntValue(fl.Level); else a.SetMapValue("alchemy_level", MsgPackNode.CreateInt(fl.Level));
                var expNode = a.GetMapValue("alchemy_exp");
                if (expNode != null) expNode.SetIntValue(0); else a.SetMapValue("alchemy_exp", MsgPackNode.CreateInt(0));   // 换级后本级经验从 0 开始
            }
            var ptNode = a.GetMapValue("alchemy_talent_points");
            if (ptNode != null) { if (ptNode.AsInt64(-1) != pts) ptNode.SetIntValue(pts); }
            else a.SetMapValue("alchemy_talent_points", MsgPackNode.CreateInt(pts));

            // 已解锁天赋 = 当前等级及以下各级解锁的天赋 + 已学的天赋
            var unlocked = new SortedSet<int>(MiscDatabase.ForgeLevels.Where(x => x.Level <= fl.Level).SelectMany(x => x.Unlocks));
            foreach (var id in learnedIds) unlocked.Add(id);
            a.SetMapValue("alchemy_unlocked_talents", MsgPackNode.CreateArray(unlocked.Select(x => MsgPackNode.CreateInt(x)).ToList()));

            // 已学天赋：保留原来的顺序，去掉取消勾选的，新勾的加在后面
            var ln = a.GetMapValue("alchemy_learned_talents");
            var order = new List<int>();
            if (ln != null && ln.Kind == MsgPackKind.Array) foreach (var x in ln.ArrayItems) { int v = x.AsInt32(0); if (learnedIds.Contains(v) && !order.Contains(v)) order.Add(v); }
            foreach (var id in learnedIds) if (!order.Contains(id)) order.Add(id);
            bool learnedChanged = ln == null || ln.Kind != MsgPackKind.Array || !ln.ArrayItems.Select(x => x.AsInt32(0)).SequenceEqual(order);
            if (learnedChanged) a.SetMapValue("alchemy_learned_talents", MsgPackNode.CreateArray(order.Select(x => MsgPackNode.CreateInt(x)).ToList()));

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已写入炼器：{0} 级 {1}，天赋点 {2}，已学天赋 {3} 个，并写入 [{4}]。", fl.Level, fl.Title, pts, order.Count, currentSlot.SlotName);
        }
        private static readonly int[] CurrencyItemIds = { 50000, 50002, 50001 };

        private void BuildRepTab(TabPage tab)
        {
            var split = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel2 };
            Shown += (s, e) => { try { split.SplitterDistance = Math.Max(300, split.Width - 470); } catch { } };

            var pnlL = split.Panel1; pnlL.Padding = new Padding(8);
            var lblL = new Label { Text = "货币与声望（选中一行，在下面填新数值）", Dock = DockStyle.Top, Height = 24, Font = new Font(Font, FontStyle.Bold) };
            lvRep = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            lvRep.Columns.Add("类别", 90); lvRep.Columns.Add("名称", 150); lvRep.Columns.Add("当前值", 120); lvRep.Columns.Add("范围", 160);
            lvRep.SelectedIndexChanged += (s, e) =>
            {
                if (lvRep.SelectedItems.Count == 0) return;
                var tag = (object[])lvRep.SelectedItems[0].Tag;
                long min = (long)tag[2], max = (long)tag[3], cur = (long)tag[4];
                numRep.Minimum = min; numRep.Maximum = max;
                numRep.Value = Math.Max(min, Math.Min(max, cur));
            };
            var bot = new Panel { Dock = DockStyle.Bottom, Height = 46 };
            var lblN = new Label { Text = "新数值：", Location = new Point(2, 16), AutoSize = true };
            numRep = new NumericUpDown { Location = new Point(64, 12), Width = 130, Minimum = -999999999, Maximum = 999999999, ThousandsSeparator = true };
            var btnRep = new Button { Text = "写入", Location = new Point(204, 9), Size = new Size(100, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnRep.Click += (s, e) => SetSelectedRepAndWrite();
            bot.Controls.AddRange(new Control[] { lblN, numRep, btnRep });
            pnlL.Controls.Add(lvRep); pnlL.Controls.Add(bot); pnlL.Controls.Add(lblL);

            var pnlR = split.Panel2; pnlR.Padding = new Padding(8);
            var grpFog = new GroupBox { Text = "🗺 地图迷雾", Location = new Point(8, 8), Size = new Size(440, 100) };
            lblFogInfo = new Label { Location = new Point(14, 26), Size = new Size(410, 22) };
            var btnFog = new Button { Text = "地图迷雾全开", Location = new Point(14, 54), Size = new Size(160, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnFog.Click += (s, e) => RevealFogAndWrite();
            grpFog.Controls.AddRange(new Control[] { lblFogInfo, btnFog });

            var grpPill = new GroupBox { Text = "⚗ 炼丹等级 && 丹炉", Location = new Point(8, 118), Size = new Size(440, 190) };
            var l1 = new Label { Text = "炼丹等级：", Location = new Point(14, 30), AutoSize = true };
            cmbPillLevel = new ComboBox { Location = new Point(90, 26), Width = 220, DropDownStyle = ComboBoxStyle.DropDownList };
            foreach (var pl in MiscDatabase.PillLevels) cmbPillLevel.Items.Add(pl);
            var l2 = new Label { Text = "已解锁丹炉：", Location = new Point(14, 64), AutoSize = true };
            cmbFurnace = new ComboBox { Location = new Point(90, 60), Width = 220, DropDownStyle = ComboBoxStyle.DropDownList };
            foreach (var f in MiscDatabase.Furnaces) cmbFurnace.Items.Add(f);
            var btnPill = new Button { Text = "写入炼丹等级和丹炉", Location = new Point(14, 96), Size = new Size(190, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnPill.Click += (s, e) => SetPillLevelAndWrite();
            lblPillInfo = new Label { Location = new Point(14, 132), Size = new Size(415, 52), ForeColor = Color.FromArgb(45, 75, 110) };
            grpPill.Controls.AddRange(new Control[] { l1, cmbPillLevel, l2, cmbFurnace, btnPill, lblPillInfo });

            // 炼器等级 / 天赋点 / 炼器天赋
            var grpForge = new GroupBox { Text = "⚒ 炼器等级 && 炼器天赋", Location = new Point(8, 318), Size = new Size(440, 330) };
            var lf1 = new Label { Text = "炼器等级：", Location = new Point(14, 30), AutoSize = true };
            cmbForgeLevel = new ComboBox { Location = new Point(90, 26), Width = 180, DropDownStyle = ComboBoxStyle.DropDownList };
            foreach (var fl in MiscDatabase.ForgeLevels) cmbForgeLevel.Items.Add(fl);
            var lf2 = new Label { Text = "天赋点：", Location = new Point(284, 30), AutoSize = true };
            numForgePoints = new NumericUpDown { Location = new Point(340, 26), Width = 80, Minimum = 0, Maximum = 99999 };
            var lf3 = new Label { Text = "已学炼器天赋（打勾 = 已学）：", Location = new Point(14, 62), AutoSize = true };
            clbForgeTalents = new CheckedListBox { Location = new Point(14, 82), Size = new Size(412, 180), CheckOnClick = true, HorizontalScrollbar = true };
            foreach (var ft in MiscDatabase.ForgeTalents) clbForgeTalents.Items.Add(ft);
            var btnForge = new Button { Text = "写入炼器等级、天赋点和天赋", Location = new Point(14, 270), Size = new Size(230, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnForge.Click += (s, e) => SetForgeAndWrite();
            var btnForgeAll = new Button { Text = "全部勾上", Location = new Point(252, 270), Size = new Size(90, 30) };
            btnForgeAll.Click += (s, e) => { for (int i = 0; i < clbForgeTalents.Items.Count; i++) clbForgeTalents.SetItemChecked(i, true); };
            lblForgeInfo = new Label { Location = new Point(14, 304), Size = new Size(415, 22), ForeColor = Color.FromArgb(45, 75, 110) };
            grpForge.Controls.AddRange(new Control[] { lf1, cmbForgeLevel, lf2, numForgePoints, lf3, clbForgeTalents, btnForge, btnForgeAll, lblForgeInfo });
            // 炼丹 / 炼器搬到单独的【炼丹 / 炼器】页
            pillGroupForMove = grpPill;
            forgeGroupForMove = grpForge;
            pnlR.AutoScroll = true;

            var lblNote = new Label
            {
                Location = new Point(8, 116), Size = new Size(440, 24), ForeColor = Color.FromArgb(120, 90, 40),
                Text = "炼丹等级、丹炉、炼丹天赋、丹方图鉴和炼器，在左侧【炼丹 / 炼器】页。"
            };
            pnlR.Controls.AddRange(new Control[] { grpFog, lblNote, BuildDifficultyGroup(), BuildAvatarGroup() });
            tab.Controls.Add(split);
        }

        private GroupBox pillGroupForMove;
        private GroupBox forgeGroupForMove;

        private long GetBagItemTotal(int itemId)
        {
            long total = 0;
            var items = GetBagItemsNode();
            if (items == null) return 0;
            foreach (var cell in items.ArrayItems)
            {
                if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                var m = cell.ArrayItems[1];
                if (m.Kind != MsgPackKind.Map) continue;
                var id = m.GetMapValue("item_id");
                if (id != null && id.AsInt32(0) == itemId) total += m.GetMapValue("count") != null ? m.GetMapValue("count").AsInt64(0) : 0;
            }
            return total;
        }

        private void RefreshRepTab()
        {
            if (lvRep == null) return;
            int keepIdx = lvRep.SelectedIndices.Count > 0 ? lvRep.SelectedIndices[0] : -1;
            lvRep.BeginUpdate();
            lvRep.Items.Clear();
            Action<string, string, string, long, long, long, int> add = (cat, name, key, min, max, cur, id) =>
            {
                var lvi = new ListViewItem(cat) { Tag = new object[] { key, id, min, max, cur } };
                lvi.SubItems.Add(name); lvi.SubItems.Add(cur.ToString("N0")); lvi.SubItems.Add(string.Format("{0:N0} ~ {1:N0}", min, max));
                lvRep.Items.Add(lvi);
            };
            foreach (var iid in CurrencyItemIds)
            {
                ItemInfo info; GameDatabase.Items.TryGetValue(iid, out info);
                add("货币", info != null ? info.Name : iid.ToString(), "item", 0, 999999999, GetBagItemTotal(iid), iid);
            }
            var bv = GetBehaviorValueNode();
            var city = bv != null ? bv.GetMapValue("city_reputes") : null;
            var sect = bv != null ? bv.GetMapValue("sect_reputes") : null;
            foreach (var t in MiscDatabase.Towns.OrderBy(x => x.Key))
            {
                var v = city != null ? city.GetMapValueByInt(t.Key) : null;
                add("城镇声望", t.Value, "city", 0, 999999, v != null ? v.AsInt64(0) : 0, t.Key);
            }
            foreach (var s in MiscDatabase.Sects.OrderBy(x => x.Key))
            {
                var v = sect != null ? sect.GetMapValueByInt(s.Key) : null;
                add("宗门声望", s.Value, "sect", -999999, 999999, v != null ? v.AsInt64(0) : 0, s.Key);
            }
            lvRep.EndUpdate();
            if (keepIdx >= 0 && keepIdx < lvRep.Items.Count) lvRep.Items[keepIdx].Selected = true;

            // 迷雾
            var pm = GetPlayerModelNode();
            var fog = pm != null ? pm.GetMapValue("map_fog_seen_regions") : null;
            var seen = fog != null ? fog.GetMapValueByInt(200) : null;
            int seenCount = seen != null && seen.ArrayItems != null ? seen.ArrayItems.Count : 0;
            lblFogInfo.Text = string.Format("世界地图共 {0} 块迷雾区域，已揭开 {1} 块。", FogRegionIds.Length, seenCount);

            // 炼丹
            var rp = pm != null ? pm.GetMapValue("refining_pills") : null;
            int lv = rp != null && rp.GetMapValue("rp_level") != null ? rp.GetMapValue("rp_level").AsInt32(1) : 1;
            long exp = rp != null && rp.GetMapValue("rp_exp") != null ? rp.GetMapValue("rp_exp").AsInt64(0) : 0;
            int fu = rp != null && rp.GetMapValue("rp_unlocked_furnace") != null ? rp.GetMapValue("rp_unlocked_furnace").AsInt32(1) : 1;
            var pli = MiscDatabase.PillLevels.FirstOrDefault(x => x.Level == lv);
            if (pli != null) cmbPillLevel.SelectedItem = pli;
            var fi = MiscDatabase.Furnaces.FirstOrDefault(x => x.Id == fu);
            if (fi != null) cmbFurnace.SelectedItem = fi;
            lblPillInfo.Text = string.Format("当前：{0} 级（经验 {1}），已解锁丹炉 {2} 个。", lv, exp, fu);
            RefreshForgeUI();
            RefreshAvatarUI();
        }

        private void SetSelectedRepAndWrite()
        {
            if (currentSlot == null || lvRep.SelectedItems.Count == 0) { MessageBox.Show(this, "请先在列表里选一行。", "提示"); return; }
            var tag = (object[])lvRep.SelectedItems[0].Tag;
            string key = (string)tag[0]; int id = (int)tag[1];
            long v = (long)numRep.Value;
            string name = lvRep.SelectedItems[0].SubItems[1].Text;
            ReloadIfDiskChanged();
            if (key == "item")
            {
                if (!SetBagItemTotal(id, v)) return;
            }
            else
            {
                var bv = GetBehaviorValueNode();
                if (bv == null) { MessageBox.Show(this, "存档里没找到声望数据。", "错误"); return; }
                string field = key == "city" ? "city_reputes" : "sect_reputes";
                var map = bv.GetMapValue(field);
                if (map == null || map.Kind != MsgPackKind.Map) { map = MsgPackNode.CreateMap(); bv.SetMapValue(field, map); }
                var node = map.GetMapValueByInt(id);
                if (node != null) node.SetIntValue(v); else SetIntKeyValue(map, id, MsgPackNode.CreateInt(v));
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把【{0}】改为 {1:N0}，并写入 [{2}]。", name, v, currentSlot.SlotName);
        }

        // 把某种普通物品的总数设成 total（多删少补，只动普通格式的格子）
        private bool SetBagItemTotal(int itemId, long total)
        {
            ItemInfo info;
            if (!GameDatabase.Items.TryGetValue(itemId, out info)) return false;
            var items = GetBagItemsNode();
            var bag = GetBagNode();
            if (items == null || bag == null) { MessageBox.Show(this, "存档里没找到背包数据。", "错误"); return false; }
            var cells = new List<MsgPackNode>();
            foreach (var cell in items.ArrayItems)
            {
                if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                if (cell.ArrayItems[0].AsInt64(-1) != 0) continue;
                var m = cell.ArrayItems[1];
                var idn = m.Kind == MsgPackKind.Map ? m.GetMapValue("item_id") : null;
                if (idn != null && idn.AsInt32(0) == itemId) cells.Add(cell);
            }
            long remaining = total;
            foreach (var cell in cells)
            {
                var cnt = cell.ArrayItems[1].GetMapValue("count");
                long put = Math.Min(info.MaxPerGrid, remaining);
                if (put > 0) { if (cnt.AsInt64(-1) != put) cnt.SetIntValue(put); remaining -= put; }
                else
                {
                    int idx = items.ArrayItems.IndexOf(cell);
                    var nil = CreateNil(); nil.Parent = items;
                    items.ArrayItems[idx] = nil;
                    items.MarkModified();
                }
            }
            if (remaining > 0)
            {
                // 剩下的用添加逻辑（不弹确认，直接新开格子）
                AppendNewStacks(info, remaining, 1);
            }
            return true;
        }

        // 直接新开格子（不做确认/不补已有格子），供内部使用
        private void AppendNewStacks(ItemInfo info, long amount, int pillGrade)
        {
            var bag = GetBagNode();
            var items = GetBagItemsNode();
            bool oneEach = info.Format == 2 || info.Format == 4 || info.Format == 5;
            long max = oneEach ? 1 : info.MaxPerGrid;
            var nextUidNode = bag.GetMapValue("next_uid");
            long nextUid = nextUidNode != null ? nextUidNode.AsInt64(0) : 0;
            foreach (var cell in items.ArrayItems)
            {
                if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2) continue;
                var u = cell.ArrayItems[1].Kind == MsgPackKind.Map ? cell.ArrayItems[1].GetMapValue("uid") : null;
                if (u != null && u.AsInt64(0) >= nextUid) nextUid = u.AsInt64(0) + 1;
            }
            long nowMs = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
            bool useNpcCraft = BagUsesNpcCraft(items);
            long remaining = amount;
            int guard = 0;
            while (remaining > 0 && guard++ < MaxNewStacksPerAdd)
            {
                long c = Math.Min(max, remaining);
                var m = MsgPackNode.CreateMap();
                AddFormatFieldsWithNpcCraft(m, info, pillGrade, useNpcCraft);
                m.SetMapValue("item_id", MsgPackNode.CreateInt(info.Id));
                m.SetMapValue("count", MsgPackNode.CreateInt(c));
                m.SetMapValue("is_new", MsgPackNode.CreateBool(true));
                m.SetMapValue("is_equipped", MsgPackNode.CreateBool(false));
                m.SetMapValue("timestamp_get", MsgPackNode.CreateInt(nowMs));
                m.SetMapValue("uid", MsgPackNode.CreateInt(nextUid));
                var cellNew = MsgPackNode.CreateArray(new List<MsgPackNode> { MsgPackNode.CreateInt(info.Format), m });
                cellNew.Parent = items;
                items.ArrayItems.Add(cellNew);
                nextUid++;
                remaining -= c;
            }
            items.MarkModified();
            if (nextUidNode != null) nextUidNode.SetIntValue(nextUid); else bag.SetMapValue("next_uid", MsgPackNode.CreateInt(nextUid));
        }

        private static readonly int[] FogRegionIds = { 20001, 20002, 20003, 20004 };

        private void RevealFogAndWrite()
        {
            if (currentSlot == null) return;
            ReloadIfDiskChanged();
            var pm = GetPlayerModelNode();
            if (pm == null) return;
            var fog = pm.GetMapValue("map_fog_seen_regions");
            if (fog == null || fog.Kind != MsgPackKind.Map) { fog = MsgPackNode.CreateMap(); pm.SetMapValue("map_fog_seen_regions", fog); }
            var seen = fog.GetMapValueByInt(200);
            if (seen == null || seen.Kind != MsgPackKind.Array) { seen = MsgPackNode.CreateArray(); SetIntKeyValue(fog, 200, seen); }
            var have = new HashSet<long>(seen.ArrayItems.Select(x => x.AsInt64(0)));
            int added = 0;
            foreach (var r in FogRegionIds)
                if (!have.Contains(r)) { var n = MsgPackNode.CreateInt(r); n.Parent = seen; seen.ArrayItems.Add(n); added++; }
            if (added == 0) { lblStatus.Text = "地图迷雾已经全部揭开了。"; return; }
            seen.MarkModified();
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已揭开 {0} 块地图迷雾，并写入 [{1}]。", added, currentSlot.SlotName);
        }

        private void SetPillLevelAndWrite()
        {
            if (currentSlot == null) return;
            var pl = cmbPillLevel.SelectedItem as PillLevelInfo;
            var fu = cmbFurnace.SelectedItem as FurnaceInfo;
            if (pl == null || fu == null) return;
            ReloadIfDiskChanged();
            var pm = GetPlayerModelNode();
            var rp = pm != null ? pm.GetMapValue("refining_pills") : null;
            if (rp == null || rp.Kind != MsgPackKind.Map) { MessageBox.Show(this, "存档里没找到炼丹数据。", "错误"); return; }
            var lvNode = rp.GetMapValue("rp_level");
            var expNode = rp.GetMapValue("rp_exp");
            int oldLv = lvNode != null ? lvNode.AsInt32(1) : 1;
            if (oldLv != pl.Level)
            {
                if (lvNode != null) lvNode.SetIntValue(pl.Level); else rp.SetMapValue("rp_level", MsgPackNode.CreateInt(pl.Level));
                if (expNode != null) expNode.SetIntValue(pl.Exp); else rp.SetMapValue("rp_exp", MsgPackNode.CreateInt(pl.Exp));
            }
            var fuNode = rp.GetMapValue("rp_unlocked_furnace");
            if (fuNode != null) fuNode.SetIntValue(fu.Id); else rp.SetMapValue("rp_unlocked_furnace", MsgPackNode.CreateInt(fu.Id));
            // 背包里补上缺的丹炉物品
            int addedFurnace = 0;
            foreach (var f in MiscDatabase.Furnaces.Where(x => x.Id <= fu.Id))
            {
                ItemInfo info;
                if (GetBagItemTotal(f.ItemId) == 0 && GameDatabase.Items.TryGetValue(f.ItemId, out info)) { AppendNewStacks(info, 1, 1); addedFurnace++; }
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已把炼丹等级改为 {0}，已解锁丹炉 {1} 个{2}，并写入 [{3}]。", pl.Level, fu.Id,
                addedFurnace > 0 ? string.Format("（背包补了 {0} 个丹炉）", addedFurnace) : "", currentSlot.SlotName);
        }

        // ---------------- 功法 / 心法 直接学会 ----------------
        private ListView lvLearn;

        private void BuildLearnTab(TabPage tab)
        {
            var pnl = new Panel { Dock = DockStyle.Fill, Padding = new Padding(10) };
            var top = new Label
            {
                Dock = DockStyle.Top, Height = 40, ForeColor = Color.FromArgb(45, 75, 110),
                Text = "列出所有有秘籍的功法和心法（可按住 Ctrl / Shift 多选）。学心法时会和游戏一样：同时学会它的初始功法，并建好它的技能槽。\r\n比较稳妥的做法仍是在【背包物品】里加秘籍、进游戏使用。"
            };
            lvLearn = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            foreach (var col in new[] { "名称", "类型", "阶", "ID", "状态" }) lvLearn.Columns.Add(col, col == "名称" ? 160 : 80);
            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 46 };
            var btnLearn = new Button { Text = "学会选中的", Location = new Point(2, 8), Size = new Size(140, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnLearn.Click += (s, e) => LearnAndWrite(false);
            var btnAll = new Button { Text = "学会全部未学的", Location = new Point(150, 8), Size = new Size(140, 30) };
            btnAll.Click += (s, e) => LearnAndWrite(true);
            bottom.Controls.AddRange(new Control[] { btnLearn, btnAll });

            // 辅助功法：同道的共鸣技能（没有秘籍，游戏里靠和同道共鸣获得）
            var grpSup = new GroupBox { Text = "辅助功法（同道共鸣技能，没有秘籍）", Dock = DockStyle.Bottom, Height = 300, Padding = new Padding(8) };
            lvSupport = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            foreach (var col in new[] { "辅助功法", "阶", "五行", "同道", "同道境界", "状态", "共鸣境界" }) lvSupport.Columns.Add(col, col == "辅助功法" ? 110 : col == "共鸣境界" || col == "同道境界" || col == "阶" ? 100 : 60);
            lvSupport.SelectedIndexChanged += (s, e) => ShowSupportDesc();
            txtSupportDesc = new TextBox { Dock = DockStyle.Right, Width = 380, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.FromArgb(252, 251, 246) };
            var supBtns = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 42, Padding = new Padding(0, 6, 0, 0) };
            var btnSupLearn = new Button { Text = "学会选中的", Size = new Size(110, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnSupLearn.Click += (s, e) => LearnSupportAndWrite(false);
            var btnSupAll = new Button { Text = "学会全部", Size = new Size(90, 30) };
            btnSupAll.Click += (s, e) => LearnSupportAndWrite(true);
            var lblRes = new Label { Text = "　选中的共鸣境界改为：", AutoSize = true, Padding = new Padding(0, 8, 0, 0) };
            cmbSupportRealm = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 150 };
            cmbSupportRealm.Items.AddRange(new object[] { "跟同道境界一致", "炼气（无共鸣加成）", "筑基", "结丹" });
            cmbSupportRealm.SelectedIndex = 0;
            var btnSupRealm = new Button { Text = "写入共鸣境界", Size = new Size(120, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnSupRealm.Click += (s, e) => SetSupportRealmAndWrite();
            supBtns.Controls.AddRange(new Control[] { btnSupLearn, btnSupAll, lblRes, cmbSupportRealm, btnSupRealm });
            grpSup.Controls.Add(lvSupport); grpSup.Controls.Add(txtSupportDesc); grpSup.Controls.Add(supBtns);

            pnl.Controls.Add(lvLearn); pnl.Controls.Add(bottom); pnl.Controls.Add(grpSup); pnl.Controls.Add(top);
            tab.Controls.Add(pnl);
        }

        // ---------------- 辅助功法 / 共鸣 ----------------
        //   combat.learned_support_skills  {技能id: 1}
        //   combat.resonance_skill_realms  {技能id: 共鸣境界}：等于对应同道的大境界（2 筑基解锁筑基共鸣，3 结丹再解锁结丹共鸣）
        //   combat.ever_obtained_resonance_skill = true
        private ListView lvSupport;
        private TextBox txtSupportDesc;
        private ComboBox cmbSupportRealm;
        private const int MaxResonanceRealm = 3;   // 共鸣加成只有筑基、结丹两段

        private int ResonanceRealmFor(SupportSkillInfo sk)
        {
            int r = GetNpcRealm(sk.NpcId);
            return Math.Max(1, Math.Min(MaxResonanceRealm, r));
        }

        private void RefreshSupportList()
        {
            if (lvSupport == null) return;
            var keep = new HashSet<int>(lvSupport.SelectedItems.Cast<ListViewItem>().Select(x => (int)x.Tag));
            var c = GetCombatNode();
            var learned = c != null ? c.GetMapValue("learned_support_skills") : null;
            var realms = c != null ? c.GetMapValue("resonance_skill_realms") : null;
            int playerRealm = GetPlayerRealm();
            lvSupport.BeginUpdate();
            lvSupport.Items.Clear();
            foreach (var sk in MiscDatabase.SupportSkills.OrderBy(x => x.Tier).ThenBy(x => x.Id))
            {
                bool has = learned != null && learned.Kind == MsgPackKind.Map && learned.GetMapValueByInt(sk.Id) != null;
                var rn = realms != null && realms.Kind == MsgPackKind.Map ? realms.GetMapValueByInt(sk.Id) : null;
                int npcRealm = GetNpcRealm(sk.NpcId);
                var it = new ListViewItem(sk.Name) { Tag = sk.Id };
                it.SubItems.Add(RealmShort(sk.Tier));
                it.SubItems.Add(PillDatabase.ElementName(sk.Element));
                it.SubItems.Add(NpcName(sk.NpcId));
                it.SubItems.Add(npcRealm > 0 ? RealmNameOf(npcRealm) : "不在存档里");
                it.SubItems.Add(has ? "已学" : "未学");
                // 存档里没有这一门的记录时，游戏按同道当前的境界算（用户在游戏里核对过：桐雪剑意没记录，游戏显示筑基期）
                int autoRealm = Math.Max(1, Math.Min(MaxResonanceRealm, npcRealm));
                it.SubItems.Add(!has ? "" : rn == null ? (npcRealm > 0 ? RealmNameOf(autoRealm) + "·自动" : "按同道境界") : RealmNameOf(rn.AsInt32(0)));
                if (!has) it.ForeColor = Color.Gray;
                else if (rn != null && rn.AsInt32(0) < Math.Min(MaxResonanceRealm, npcRealm)) it.BackColor = Color.FromArgb(255, 243, 220);
                if (sk.Tier > playerRealm && playerRealm > 0) it.SubItems[1].Text += "（高于你）";
                if (keep.Contains(sk.Id)) it.Selected = true;
                lvSupport.Items.Add(it);
            }
            lvSupport.EndUpdate();
            ShowSupportDesc();
        }

        private void ShowSupportDesc()
        {
            if (txtSupportDesc == null) return;
            if (lvSupport.SelectedItems.Count == 0)
            {
                txtSupportDesc.Text = "在左边选一门辅助功法查看说明。\r\n\r\n共鸣境界等于对应同道的大境界：同道到筑基解锁筑基共鸣，到结丹再解锁结丹共鸣。同道突破后游戏会自己升级；标橙色的是共鸣境界比同道境界低的。\r\n\r\n标「·自动」的是存档里没有单独记录，游戏直接按同道现在的境界算，不用改。";
                return;
            }
            var sk = MiscDatabase.SupportSkills.FirstOrDefault(x => x.Id == (int)lvSupport.SelectedItems[0].Tag);
            if (sk == null) return;
            var sb = new StringBuilder();
            sb.AppendLine(string.Format("【{0}】{1}阶 · {2} · 同道：{3}", sk.Name, RealmShort(sk.Tier), PillDatabase.ElementName(sk.Element), NpcName(sk.NpcId)));
            sb.AppendLine(sk.Desc);
            foreach (var r in MiscDatabase.Resonances.Where(x => x.NpcId == sk.NpcId).OrderBy(x => x.UnlockLayer))
            {
                var li = MiscDatabase.Layers.FirstOrDefault(x => x.Id == r.UnlockLayer);
                sb.AppendLine();
                sb.AppendLine(string.Format("◆ {0}（同道到{1}）：{2}", r.Name, li != null ? RealmNameOf(li.Realm) : "第 " + r.UnlockLayer + " 层", r.Desc));
            }
            txtSupportDesc.Text = sb.ToString().Replace("\n", "\r\n").Replace("\r\r\n", "\r\n");
        }

        private void LearnSupportAndWrite(bool all)
        {
            if (currentSlot == null || lvSupport == null) return;
            var ids = (all ? lvSupport.Items.Cast<ListViewItem>() : lvSupport.SelectedItems.Cast<ListViewItem>())
                .Where(x => x.SubItems[5].Text == "未学").Select(x => (int)x.Tag).ToList();
            if (ids.Count == 0) { MessageBox.Show(this, all ? "辅助功法已经全部学会了。" : "请先选中未学的辅助功法。", "提示"); return; }
            var skills = ids.Select(id => MiscDatabase.SupportSkills.First(x => x.Id == id)).ToList();
            int playerRealm = GetPlayerRealm();
            var high = skills.Where(x => x.Tier > playerRealm).Select(x => x.Name + "（" + RealmShort(x.Tier) + "阶）").ToList();
            var lines = skills.Select(x => string.Format("• {0}（同道 {1}，共鸣境界设为 {2}）", x.Name, NpcName(x.NpcId), RealmNameOf(ResonanceRealmFor(x)))).ToList();
            string msg = "要学会这些辅助功法：\n" + string.Join("\n", lines) +
                (high.Count > 0 ? "\n\n注意：" + string.Join("、", high) + " 比你现在的境界高，游戏里可能要到那个境界才能装备。" : "") +
                "\n\n游戏里辅助功法是靠和同道共鸣获得的，这里直接记为已学，不会触发共鸣剧情。\n（写入前会自动备份）\n\n确定要写入吗？";
            if (MessageBox.Show(this, msg, "学会辅助功法", MessageBoxButtons.YesNo, high.Count > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Question) != DialogResult.Yes) return;
            ReloadIfDiskChanged();
            var c = GetCombatNode();
            if (c == null) return;
            var learned = c.GetMapValue("learned_support_skills");
            if (learned == null || learned.Kind != MsgPackKind.Map) { MessageBox.Show(this, "存档里没找到辅助功法数据（可能是很早的版本）。", "错误"); return; }
            var realms = c.GetMapValue("resonance_skill_realms");
            if (realms == null || realms.Kind != MsgPackKind.Map) { realms = MsgPackNode.CreateMap(); c.SetMapValue("resonance_skill_realms", realms); }
            int n = 0;
            foreach (var sk in skills)
            {
                if (learned.GetMapValueByInt(sk.Id) == null) { SetIntKeyValue(learned, sk.Id, MsgPackNode.CreateInt(1)); n++; }
                if (realms.GetMapValueByInt(sk.Id) == null) SetIntKeyValue(realms, sk.Id, MsgPackNode.CreateInt(ResonanceRealmFor(sk)));
            }
            var ever = c.GetMapValue("ever_obtained_resonance_skill");
            if (ever == null || !ever.AsBool(false)) c.SetMapValue("ever_obtained_resonance_skill", MsgPackNode.CreateBool(true));
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 新学会辅助功法 {0} 门（{1}），并写入 [{2}]。", n, string.Join("、", skills.Select(x => x.Name)), currentSlot.SlotName);
        }

        private void SetSupportRealmAndWrite()
        {
            if (currentSlot == null || lvSupport == null) return;
            var ids = lvSupport.SelectedItems.Cast<ListViewItem>().Where(x => x.SubItems[5].Text == "已学").Select(x => (int)x.Tag).ToList();
            if (ids.Count == 0) { MessageBox.Show(this, "请先选中已学的辅助功法（没学的先点【学会选中的】）。", "提示"); return; }
            int mode = cmbSupportRealm.SelectedIndex;   // 0 跟同道一致，1 炼气，2 筑基，3 结丹
            var skills = ids.Select(id => MiscDatabase.SupportSkills.First(x => x.Id == id)).ToList();
            var above = skills.Where(x => mode > 0 && mode > Math.Max(1, GetNpcRealm(x.NpcId))).Select(x => x.Name + "（" + NpcName(x.NpcId) + " 是" + RealmNameOf(GetNpcRealm(x.NpcId)) + "）").ToList();
            if (above.Count > 0 && MessageBox.Show(this, "这些共鸣境界会比同道本人的境界高：\n• " + string.Join("\n• ", above) +
                    "\n\n游戏有可能在读档或同道变化时按同道境界重算。确定还要写入吗？", "高于同道境界", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            ReloadIfDiskChanged();
            var c = GetCombatNode();
            var realms = c != null ? c.GetMapValue("resonance_skill_realms") : null;
            if (c == null) return;
            if (realms == null || realms.Kind != MsgPackKind.Map) { realms = MsgPackNode.CreateMap(); c.SetMapValue("resonance_skill_realms", realms); }
            var done = new List<string>();
            foreach (var sk in skills)
            {
                int v = mode == 0 ? ResonanceRealmFor(sk) : mode;
                var cur = realms.GetMapValueByInt(sk.Id);
                if (cur != null && cur.AsInt32(0) == v) continue;
                SetIntKeyValue(realms, sk.Id, MsgPackNode.CreateInt(v));
                done.Add(sk.Name + "→" + RealmNameOf(v));
            }
            if (done.Count == 0) { lblStatus.Text = "共鸣境界没有变化，没有写入。"; return; }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已改共鸣境界：{0}，并写入 [{1}]。", string.Join("、", done), currentSlot.SlotName);
        }

        private HashSet<long> GetLearnedSkillIds()
        {
            var c = GetCombatNode();
            var ls = c != null ? c.GetMapValue("learned_skills") : null;
            var set = new HashSet<long>();
            if (ls != null && ls.Kind == MsgPackKind.Map) foreach (var kv in ls.MapEntries) set.Add(kv.Key.AsInt64(0));
            return set;
        }

        private HashSet<long> GetLearnedPassiveIds()
        {
            var c = GetCombatNode();
            var lp = c != null ? c.GetMapValue("learned_core_passives") : null;
            var set = new HashSet<long>();
            if (lp != null && lp.Kind == MsgPackKind.Array) foreach (var x in lp.ArrayItems) set.Add(x.AsInt64(0));
            return set;
        }

        private void RefreshLearnTab()
        {
            if (lvLearn == null) return;
            RefreshSupportList();
            var ls = GetLearnedSkillIds(); var lp = GetLearnedPassiveIds();
            lvLearn.BeginUpdate();
            lvLearn.Items.Clear();
            foreach (var p in MiscDatabase.Passives.Values.Where(x => x.BookItemId > 0).OrderBy(x => x.Tier).ThenBy(x => x.Id))
            {
                bool has = lp.Contains(p.Id);
                var lvi = new ListViewItem(p.Name) { Tag = "p:" + p.Id };
                lvi.SubItems.Add("心法"); lvi.SubItems.Add(p.Tier.ToString()); lvi.SubItems.Add(p.Id.ToString()); lvi.SubItems.Add(has ? "已学" : "未学");
                if (has) lvi.ForeColor = Color.Gray;
                lvLearn.Items.Add(lvi);
            }
            foreach (var s in MiscDatabase.Skills.Values.Where(x => x.BookItemId > 0).OrderBy(x => x.Tier).ThenBy(x => x.Id))
            {
                bool has = ls.Contains(s.Id);
                var lvi = new ListViewItem(s.Name) { Tag = "s:" + s.Id };
                lvi.SubItems.Add("功法"); lvi.SubItems.Add(s.Tier.ToString()); lvi.SubItems.Add(s.Id.ToString()); lvi.SubItems.Add(has ? "已学" : "未学");
                if (has) lvi.ForeColor = Color.Gray;
                lvLearn.Items.Add(lvi);
            }
            lvLearn.EndUpdate();
        }

        private void LearnAndWrite(bool all)
        {
            if (currentSlot == null) return;
            var targets = new List<string>();
            foreach (ListViewItem it in (all ? lvLearn.Items.Cast<ListViewItem>() : lvLearn.SelectedItems.Cast<ListViewItem>()))
                if (it.SubItems[4].Text == "未学") targets.Add((string)it.Tag);
            if (targets.Count == 0) { MessageBox.Show(this, all ? "已经全部学会了。" : "请先选中未学的功法/心法。", "提示"); return; }
            if (all && MessageBox.Show(this, string.Format("确定要一次学会 {0} 门功法/心法吗？", targets.Count), "确认", MessageBoxButtons.YesNo) != DialogResult.Yes) return;

            ReloadIfDiskChanged();
            var c = GetCombatNode();
            if (c == null) return;
            var ls = c.GetMapValue("learned_skills");
            var lp = c.GetMapValue("learned_core_passives");
            var cfgs = c.GetMapValue("core_passive_skill_configs");
            if (ls == null || ls.Kind != MsgPackKind.Map || lp == null || lp.Kind != MsgPackKind.Array || cfgs == null || cfgs.Kind != MsgPackKind.Map)
            {
                MessageBox.Show(this, "存档里没找到功法数据。", "错误");
                return;
            }
            int nSkill = 0, nPassive = 0;
            Action<int> learnSkill = sid =>
            {
                if (ls.GetMapValueByInt(sid) == null) { SetIntKeyValue(ls, sid, MsgPackNode.CreateInt(1)); nSkill++; }
            };
            foreach (var t in targets)
            {
                int id = int.Parse(t.Substring(2));
                if (t[0] == 's') { learnSkill(id); continue; }
                PassiveInfo p;
                if (!MiscDatabase.Passives.TryGetValue(id, out p)) continue;
                if (!lp.ArrayItems.Any(x => x.AsInt64(0) == id))
                {
                    var n = MsgPackNode.CreateInt(id); n.Parent = lp; lp.ArrayItems.Add(n); lp.MarkModified(); nPassive++;
                }
                foreach (var sid in p.InitSkills) learnSkill(sid);
                if (cfgs.GetMapValueByInt(id) == null)
                {
                    // 和游戏新学心法时一样：4 个槽（或配置的槽数），前面放初始功法，其余为空
                    int slots = p.SlotCount > 0 ? p.SlotCount : 4;
                    var cfg = MsgPackNode.CreateMap();
                    for (int i = 0; i < slots; i++)
                    {
                        int sid = i < p.InitSkills.Count ? p.InitSkills[i] : 0;
                        SkillInfo si;
                        int kind = sid > 0 ? (MiscDatabase.Skills.TryGetValue(sid, out si) ? si.AbilityKind : 2) : 0;
                        var slot = MsgPackNode.CreateMap();
                        slot.SetMapValue("slot_index", MsgPackNode.CreateInt(i));
                        slot.SetMapValue("skill_id", MsgPackNode.CreateInt(sid));
                        slot.SetMapValue("skill_level", MsgPackNode.CreateInt(sid > 0 ? 1 : 0));
                        slot.SetMapValue("ability_kind", MsgPackNode.CreateInt(kind));
                        SetIntKeyValue(cfg, i, slot);
                    }
                    SetIntKeyValue(cfgs, id, cfg);
                }
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 新学会心法 {0} 门、功法 {1} 门，并写入 [{2}]。", nPassive, nSkill, currentSlot.SlotName);
        }

        // ---------------- 删除背包物品 ----------------
        private void DeleteSelectedBagStack()
        {
            if (currentSlot == null || lvBag.SelectedItems.Count == 0) { MessageBox.Show(this, "请先在左边背包列表里选一格物品。", "提示"); return; }
            var tag = (long[])lvBag.SelectedItems[0].Tag;
            long uid = tag[0];
            string name = lvBag.SelectedItems[0].Text;
            ReloadIfDiskChanged();
            var cell = FindBagStackByUid(uid);
            if (cell == null) { MessageBox.Show(this, "在最新的存档里找不到这一格物品了，请刷新后再试。", "提示"); RefreshBagListView(); return; }
            var m = cell.ArrayItems[1];
            if (m.GetMapValue("is_equipped") != null && m.GetMapValue("is_equipped").AsBool(false))
            {
                MessageBox.Show(this, "这件物品正在装备中，请先在游戏里卸下再删除。", "提示");
                return;
            }
            long cnt = m.GetMapValue("count") != null ? m.GetMapValue("count").AsInt64(0) : 0;
            if (MessageBox.Show(this, string.Format("确定要删除这一格【{0}】×{1:N0} 吗？\n（写入前会自动备份）", name, cnt), "确认删除", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            var items = GetBagItemsNode();
            int idx = items.ArrayItems.IndexOf(cell);
            var nil = CreateNil(); nil.Parent = items;
            items.ArrayItems[idx] = nil;   // 游戏删除物品时也是把这一格变成空(nil)
            items.MarkModified();
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            lblStatus.Text = string.Format("✅ 已删除【{0}】×{1:N0}，并写入 [{2}]。", name, cnt, currentSlot.SlotName);
        }

        // ---------------- NPC 生死状态 / 复活 ----------------
        // 存档里每个 NPC 有 worldStatus：0 = 存活，1 = 尚未现世（还没开放地区里的路人），2 = 已故
        // 死亡后：worldStatus 改为 2；和玩家的关系从关系名单移到 playerModel.npc_relation.deceased_relations；
        //         被玩家击杀的还会在根节点 killedNpcPassiveEventRecords 留一条记录
        // relation_type 取自游戏的 NpcRelationType 枚举：1 道侣、2 师父、3 徒弟、4 好友、5 仇敌
        private const int NpcWorldStatusAlive = 0;
        private const int NpcWorldStatusDead = 2;
        private Label lblNpcAlive;
        private CheckBox chkReviveLifespan;
        private Button btnReviveNpc;

        private int GetNpcWorldStatus(int npcId)
        {
            MsgPackNode npc;
            if (!saveNpcMap.TryGetValue(npcId, out npc)) return -1;
            var ws = npc.GetMapValue("worldStatus");
            return ws != null ? ws.AsInt32(0) : 0;
        }

        // NPC 现在在哪：npcs[..].currentSpaceUuid → 根节点 spaces[uuid].spaceId → 场景路径。
        // 存档里没有这个人（还没遇到）时，用开局位置（tbinitialspacenpc）。
        private string GetNpcLocationText(int npcId, int initSpaceId)
        {
            MsgPackNode npc;
            if (saveNpcMap.TryGetValue(npcId, out npc))
            {
                string where = null;
                var su = npc.GetMapValue("currentSpaceUuid");
                var spaces = rootNode != null ? rootNode.GetMapValue("spaces") : null;
                if (su != null && su.Kind == MsgPackKind.String && spaces != null)
                {
                    var sp = spaces.GetMapValue(su.AsString());
                    var sid = sp != null ? sp.GetMapValue("spaceId") : null;
                    if (sid != null) where = MiscDatabase.SpacePath(sid.AsInt64(0)) ?? ("场景 " + sid.AsInt64(0));
                }
                if (GetNpcWorldStatus(npcId) == NpcWorldStatusDead)
                    return "✖ 已死亡｜" + (where ?? "位置未知") + "（先复活）";
                if (where != null) return where;
            }
            string init = initSpaceId > 0 ? MiscDatabase.SpacePath(initSpaceId) : null;
            return init != null ? init + "（开局位置）" : "—";
        }

        private static string NpcRelationTypeName(long t)
        {
            switch (t)
            {
                case 1: return "道侣";
                case 2: return "师父";
                case 3: return "徒弟";
                case 4: return "好友";
                case 5: return "仇敌";
                default: return "关系类型 " + t;
            }
        }

        private static bool IsDeceasedEntryOf(MsgPackNode e, int npcId)
        {
            if (e == null || e.Kind != MsgPackKind.Map) return false;
            var id = e.GetMapValue("npc_id");
            return id != null && id.AsInt64(0) == npcId;
        }

        private List<long> GetDeceasedRelationTypes(int npcId)
        {
            var res = new List<long>();
            var rel = GetRelationNode();
            var dec = rel != null ? rel.GetMapValue("deceased_relations") : null;
            if (dec == null || dec.Kind != MsgPackKind.Array || dec.ArrayItems == null) return res;
            foreach (var e in dec.ArrayItems)
            {
                if (!IsDeceasedEntryOf(e, npcId)) continue;
                var t = e.GetMapValue("relation_type");
                res.Add(t != null ? t.AsInt64(0) : 0);
            }
            return res;
        }

        private void LoadNpcAliveControls(int npcId)
        {
            if (lblNpcAlive == null) return;
            int ws = GetNpcWorldStatus(npcId);
            bool dead = ws == NpcWorldStatusDead;
            btnReviveNpc.Enabled = dead;
            chkReviveLifespan.Enabled = dead;
            if (ws < 0) { lblNpcAlive.Text = "不在当前存档"; lblNpcAlive.ForeColor = Color.Gray; return; }
            if (ws == NpcWorldStatusAlive) { lblNpcAlive.Text = "✔ 存活"; lblNpcAlive.ForeColor = Color.FromArgb(20, 110, 50); return; }
            if (dead)
            {
                var types = GetDeceasedRelationTypes(npcId);
                lblNpcAlive.Text = "✝ 已故" + (types.Count > 0 ? "（生前是你的" + string.Join("、", types.Select(NpcRelationTypeName)) + "）" : "");
                lblNpcAlive.ForeColor = Color.FromArgb(160, 40, 40);
                return;
            }
            lblNpcAlive.Text = ws == 1 ? "尚未现世（所在地区还没开放）" : "未知状态 " + ws;
            lblNpcAlive.ForeColor = Color.Gray;
        }

        private void ReviveSelectedNpcAndWrite()
        {
            if (currentSlot == null || selectedNpcId <= 0) return;
            int nid = selectedNpcId;
            string name = NpcName(nid);
            ReloadIfDiskChanged();
            MsgPackNode npc;
            if (!saveNpcMap.TryGetValue(nid, out npc)) { MessageBox.Show(this, "该 NPC 不在当前存档里。", "提示"); return; }
            if (GetNpcWorldStatus(nid) != NpcWorldStatusDead) { MessageBox.Show(this, "【" + name + "】没有死亡，不需要复活。", "提示"); LoadNpcAliveControls(nid); return; }

            var types = GetDeceasedRelationTypes(nid);
            bool addLife = chkReviveLifespan.Checked;
            var plan = new List<string> { "把状态改回【存活】" };
            long gUnits, gMonth;
            bool syncGrowth = TryGetCurrentGrowthPoint(out gUnits, out gMonth) && DescribeNpcGrowthFix(npc, gUnits).Count > 0;
            if (syncGrowth) plan.Add("修炼结算进度同步到现在（不同步的话复活后游戏不会给这个 NPC 结算，吃不了丹药、开悟助道点不了）");
            var restorable = types.Where(t => t != 1 || CanBond(nid)).ToList();   // 不能结缘的角色不恢复道侣
            if (restorable.Count > 0) plan.Add("恢复生前关系：" + string.Join("、", restorable.Select(NpcRelationTypeName)));
            if (addLife) plan.Add("寿元加成 +100（如果是老死的，不加寿元的话读档后可能很快又老死）");
            if (MessageBox.Show(this, string.Format("确定复活【{0}】吗？\n\n会做这些修改：\n• {1}\n\n说明：生前的剧情不会重新触发；如果他的境界被清零了，可以在上方【境界 / 寿元】里改回来。",
                    name, string.Join("\n• ", plan)), "复活 NPC", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            // 1. 状态改回存活
            var ws = npc.GetMapValue("worldStatus");
            if (ws != null) ws.SetIntValue(NpcWorldStatusAlive); else npc.SetMapValue("worldStatus", MsgPackNode.CreateInt(NpcWorldStatusAlive));
            if (syncGrowth) ApplyNpcGrowthFix(npc, gUnits, gMonth);

            // 2. 从已故关系里移出，放回原来的关系名单
            var restored = new List<string>();
            var skipped = new List<string>();
            var rel = GetRelationNode();
            if (rel != null && types.Count > 0)
            {
                var dec = rel.GetMapValue("deceased_relations");
                dec.ArrayItems.RemoveAll(e => IsDeceasedEntryOf(e, nid));
                dec.MarkModified();
                foreach (var t in types.Distinct())
                {
                    if (t == 1 && !CanBond(nid)) { skipped.Add("道侣（游戏设定里这名角色不能结缘）"); continue; }
                    if (t == 2)
                    {
                        var m = rel.GetMapValue("master_npc_id");
                        long cur = m != null ? m.AsInt64(0) : 0;
                        if (cur > 0 && cur != nid) { skipped.Add("师父（你现在已经有师父【" + NpcName((int)cur) + "】）"); continue; }
                        if (m != null && m.Kind == MsgPackKind.Int) m.SetIntValue(nid); else rel.SetMapValue("master_npc_id", MsgPackNode.CreateInt(nid));
                        restored.Add("师父");
                        continue;
                    }
                    string key = t == 1 ? "dao_companion_npc_ids" : t == 3 ? "disciple_npc_ids" : t == 4 ? "friend_npc_ids" : t == 5 ? "enemy_npc_ids" : null;
                    if (key == null) { skipped.Add(NpcRelationTypeName(t)); continue; }
                    var list = rel.GetMapValue(key);
                    if (list == null || list.Kind != MsgPackKind.Array) { list = MsgPackNode.CreateArray(); rel.SetMapValue(key, list); }
                    if (!ReadIdList(list).Contains(nid)) { var n = MsgPackNode.CreateInt(nid); n.Parent = list; list.ArrayItems.Add(n); list.MarkModified(); }
                    if (t == 1)
                    {
                        var mn = rel.GetMapValue("dao_companion_npc_id");
                        if (mn == null || mn.AsInt64(0) <= 0) rel.SetMapValue("dao_companion_npc_id", MsgPackNode.CreateInt(nid));
                    }
                    restored.Add(NpcRelationTypeName(t));
                }
            }

            // 3. 清掉"被玩家击杀"的待触发事件记录
            var killed = rootNode.GetMapValue("killedNpcPassiveEventRecords");
            if (killed != null && killed.Kind == MsgPackKind.Array && killed.ArrayItems != null &&
                killed.ArrayItems.RemoveAll(e => IsDeceasedEntryOf(e, nid)) > 0)
                killed.MarkModified();

            // 4. 寿元加成
            if (addLife)
            {
                var lb = npc.GetMapValue("lifespan_bonus");
                long v = (lb != null ? lb.AsInt64(0) : 0) + 100;
                if (lb != null) lb.SetIntValue(v); else npc.SetMapValue("lifespan_bonus", MsgPackNode.CreateInt(v));
            }

            if (!WriteCurrentSaveImmediately(false)) return;
            LoadNpcRealmControls(nid);
            LoadNpcAliveControls(nid);
            LoadNpcGrowthControls(nid);
            RefreshNpcListView();
            lblStatus.Text = string.Format("✅ 已复活【{0}】{1}{2}，并写入 [{3}]。", name,
                restored.Count > 0 ? "，恢复关系：" + string.Join("、", restored) : "",
                skipped.Count > 0 ? "；未恢复：" + string.Join("、", skipped) : "",
                currentSlot.SlotName);
            if (skipped.Count > 0) MessageBox.Show(this, "以下关系没有自动恢复：\n• " + string.Join("\n• ", skipped), "提示");
        }

        // ---------------- NPC 修炼结算卡住 ----------------
        // 游戏用 cultivation_state.npc_growth_processed_units（结算到的时间单位，每天 12 个）和 npc_last_growth_month
        // 逐月给 NPC 结算修为 / 闭关。在世 NPC 平时都结算到当天；进度落后很多的（死了多年后被复活、旧版改境界留下过期闭关卡住的），
        // 游戏不会再给这个 NPC 补算，于是给丹药、开悟助道、传功都会失败。
        // 修法（实测有效）：结算进度对齐到其他在世 NPC 的当前值，并清掉过期闭关；境界、修为、好感都不动。
        private const long GrowthStuckMinLagUnits = 12 * 28;   // 落后超过 28 天才算卡住
        private Label lblNpcGrowth;
        private Button btnFixNpcGrowth;

        // 当前结算点：在世 NPC 里最多人用的 processed_units（= 游戏当前时间）及对应月份
        private bool TryGetCurrentGrowthPoint(out long units, out long month)
        {
            units = month = 0;
            var cnt = new Dictionary<long, int>();
            var mon = new Dictionary<long, long>();
            foreach (var npc in saveNpcMap.Values)
            {
                var ws = npc.GetMapValue("worldStatus");
                if (ws != null && ws.AsInt32(0) != NpcWorldStatusAlive) continue;
                var cs = npc.GetMapValue("cultivation_state");
                if (cs == null || cs.Kind != MsgPackKind.Map) continue;
                var p = cs.GetMapValue("npc_growth_processed_units");
                var m = cs.GetMapValue("npc_last_growth_month");
                if (p == null || p.Kind == MsgPackKind.Nil || m == null || m.Kind == MsgPackKind.Nil) continue;
                long pv = p.AsInt64(0);
                int c; cnt.TryGetValue(pv, out c); cnt[pv] = c + 1;
                mon[pv] = m.AsInt64(0);
            }
            if (cnt.Count == 0) return false;
            var best = cnt.OrderByDescending(kv => kv.Value).ThenByDescending(kv => kv.Key).First();
            // 要有足够多人一致，而且不能明显落后于最靠前的人，才信得过
            if (best.Value < 10 || best.Key < cnt.Keys.Max() - GrowthStuckMinLagUnits) return false;
            units = best.Key; month = mon[best.Key];
            return true;
        }

        // 这个 NPC 需要修的地方（空 = 正常）
        private List<string> DescribeNpcGrowthFix(MsgPackNode npc, long curUnits)
        {
            var res = new List<string>();
            var cs = npc != null ? npc.GetMapValue("cultivation_state") : null;
            if (cs == null || cs.Kind != MsgPackKind.Map) return res;
            var p = cs.GetMapValue("npc_growth_processed_units");
            if (p != null && p.Kind != MsgPackKind.Nil && curUnits - p.AsInt64(0) > GrowthStuckMinLagUnits)
            {
                long days = (curUnits - p.AsInt64(0)) / 12;
                res.Add(days >= 365 ? string.Format("结算进度停在约 {0} 年前", (days + 182) / 365) : string.Format("结算进度停在 {0} 天前", days));
            }
            var tl = cs.GetMapValue("npc_retreat_target_layer");
            var ln = cs.GetMapValue("cultivate_layer_id");
            if (tl != null && tl.Kind != MsgPackKind.Nil && ln != null && tl.AsInt64(0) <= ln.AsInt64(0))
                res.Add(string.Format("挂着过期的闭关（闭关目标【{0}】不高于现在的境界）", MiscDatabase.LayerName(tl.AsInt64(0))));
            return res;
        }

        private static void ApplyNpcGrowthFix(MsgPackNode npc, long curUnits, long curMonth)
        {
            var cs = npc.GetMapValue("cultivation_state");
            if (cs == null || cs.Kind != MsgPackKind.Map) return;
            var p = cs.GetMapValue("npc_growth_processed_units");
            if (p != null && p.Kind != MsgPackKind.Nil && curUnits - p.AsInt64(0) > GrowthStuckMinLagUnits)
            {
                p.SetIntValue(curUnits);
                var m = cs.GetMapValue("npc_last_growth_month");
                if (m != null && m.Kind != MsgPackKind.Nil) m.SetIntValue(curMonth); else cs.SetMapValue("npc_last_growth_month", MsgPackNode.CreateInt(curMonth));
            }
            var tl = cs.GetMapValue("npc_retreat_target_layer");
            var ln = cs.GetMapValue("cultivate_layer_id");
            if (tl != null && tl.Kind != MsgPackKind.Nil && ln != null && tl.AsInt64(0) <= ln.AsInt64(0)) ClearNpcRetreat(cs);
        }

        private void LoadNpcGrowthControls(int npcId)
        {
            if (lblNpcGrowth == null) return;
            btnFixNpcGrowth.Enabled = false;
            lblNpcGrowth.ForeColor = Color.Gray;
            MsgPackNode npc;
            if (!saveNpcMap.TryGetValue(npcId, out npc)) { lblNpcGrowth.Text = "不在当前存档"; return; }
            int ws = GetNpcWorldStatus(npcId);
            if (ws == NpcWorldStatusDead) { lblNpcGrowth.Text = "已故。复活时会自动同步结算进度。"; return; }
            if (ws != NpcWorldStatusAlive) { lblNpcGrowth.Text = "—"; return; }
            long u, m;
            if (!TryGetCurrentGrowthPoint(out u, out m)) { lblNpcGrowth.Text = "这个存档里看不出当前结算点，无法检查。"; return; }
            var probs = DescribeNpcGrowthFix(npc, u);
            if (probs.Count == 0) { lblNpcGrowth.Text = "✔ 正常（已结算到当天）"; lblNpcGrowth.ForeColor = Color.FromArgb(20, 110, 50); return; }
            lblNpcGrowth.Text = "⚠ 卡住了：" + string.Join("；", probs) + "。游戏不会给这个 NPC 结算，吃不了丹药、开悟助道 / 传功会失败。";
            lblNpcGrowth.ForeColor = Color.FromArgb(170, 60, 20);
            btnFixNpcGrowth.Enabled = true;
        }

        private void FixNpcGrowthAndWrite(bool all)
        {
            if (currentSlot == null) return;
            if (!all && selectedNpcId <= 0) return;
            ReloadIfDiskChanged();
            long u, m;
            if (!TryGetCurrentGrowthPoint(out u, out m)) { MessageBox.Show(this, "这个存档里看不出当前结算点（在世 NPC 太少或进度不一致），无法修复。", "提示"); return; }
            var targets = new List<KeyValuePair<int, List<string>>>();
            foreach (var kv in saveNpcMap)
            {
                if (!all && kv.Key != selectedNpcId) continue;
                if (GetNpcWorldStatus(kv.Key) != NpcWorldStatusAlive) continue;
                var probs = DescribeNpcGrowthFix(kv.Value, u);
                if (probs.Count > 0) targets.Add(new KeyValuePair<int, List<string>>(kv.Key, probs));
            }
            if (targets.Count == 0)
            {
                MessageBox.Show(this, all ? "没有发现卡住的在世 NPC。" : "【" + NpcName(selectedNpcId) + "】的结算是正常的，不需要修复。", "提示");
                if (!all) LoadNpcGrowthControls(selectedNpcId);
                return;
            }
            targets = targets.OrderByDescending(t => GetNpcSaveIntimacy(t.Key)).ToList();
            var lines = targets.Take(30).Select(t => "• " + NpcName(t.Key) + "：" + string.Join("；", t.Value)).ToList();
            if (targets.Count > 30) lines.Add(string.Format("……另外还有 {0} 人", targets.Count - 30));
            if (MessageBox.Show(this, string.Format("要修复下面 {0} 个 NPC 吗？\n\n{1}\n\n会把结算进度同步到现在，并清掉过期的闭关；境界、修为、好感都不动。卡住的这段时间不会补涨修为。",
                    targets.Count, string.Join("\n", lines)), "修复修炼结算", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            foreach (var t in targets) ApplyNpcGrowthFix(saveNpcMap[t.Key], u, m);
            if (!WriteCurrentSaveImmediately(false)) return;
            if (selectedNpcId > 0) { LoadNpcRealmControls(selectedNpcId); LoadNpcGrowthControls(selectedNpcId); }
            lblStatus.Text = string.Format("✅ 已修复 {0} 个 NPC 的修炼结算（{1}），并写入 [{2}]。读档后就能给丹药 / 开悟助道了。",
                targets.Count, string.Join("、", targets.Take(5).Select(t => NpcName(t.Key))) + (targets.Count > 5 ? " 等" : ""), currentSlot.SlotName);
        }

        // ---------------- NPC 境界 / 寿元 ----------------
        private ComboBox cmbNpcLayer;
        private NumericUpDown numNpcLifespan;

        private void LoadNpcRealmControls(int npcId)
        {
            if (cmbNpcLayer == null) return;
            MsgPackNode npc;
            bool inSave = saveNpcMap.TryGetValue(npcId, out npc);
            cmbNpcLayer.Enabled = numNpcLifespan.Enabled = inSave;
            if (!inSave) return;
            var cs = npc.GetMapValue("cultivation_state");
            int layer = cs != null && cs.GetMapValue("cultivate_layer_id") != null ? cs.GetMapValue("cultivate_layer_id").AsInt32(0) : 0;
            var li = MiscDatabase.Layers.FirstOrDefault(x => x.Id == layer);
            cmbNpcLayer.SelectedItem = li;
            var lb = npc.GetMapValue("lifespan_bonus");
            numNpcLifespan.Value = Math.Max(numNpcLifespan.Minimum, Math.Min(numNpcLifespan.Maximum, lb != null ? lb.AsInt64(0) : 0));
        }

        private void SetNpcRealmAndWrite()
        {
            if (currentSlot == null || selectedNpcId <= 0) return;
            var li = cmbNpcLayer.SelectedItem as LayerInfo;
            if (li == null) { MessageBox.Show(this, "请选择境界。", "提示"); return; }
            if (!li.IsOpen && MessageBox.Show(this,
                    string.Format("【{0}】在当前游戏版本里还没开放（游戏目前最高开放到 {1}）。\n设成没开放的境界，游戏里可能显示异常或卡住突破。\n\n确定还要写入吗？",
                        li.Name, MiscDatabase.Layers.Where(x => x.IsOpen).Select(x => x.Name).LastOrDefault() ?? "?"),
                    "境界未开放", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
            long lifespan = (long)numNpcLifespan.Value;
            ReloadIfDiskChanged();
            MsgPackNode npc;
            if (!saveNpcMap.TryGetValue(selectedNpcId, out npc)) { MessageBox.Show(this, "该 NPC 不在存档里。", "提示"); return; }
            var cs = npc.GetMapValue("cultivation_state");
            if (cs == null || cs.Kind != MsgPackKind.Map) { MessageBox.Show(this, "这个 NPC 没有修为数据。", "提示"); return; }
            var ln = cs.GetMapValue("cultivate_layer_id");
            if (ln == null || ln.AsInt32(0) != li.Id)
            {
                if (ln != null) ln.SetIntValue(li.Id); else cs.SetMapValue("cultivate_layer_id", MsgPackNode.CreateInt(li.Id));
                var ex = cs.GetMapValue("cultivate_exp");
                if (ex != null) ex.SetIntValue(0);   // 换层后当前层经验从 0 开始
                ClearNpcRetreat(cs);
            }
            else
            {
                // 境界没变：正常闭关的目标层一定比当前层高；目标层 ≤ 当前层说明是旧版本改境界留下的过期闭关，顺手清掉
                var tl = cs.GetMapValue("npc_retreat_target_layer");
                if (tl != null && tl.Kind != MsgPackKind.Nil && tl.AsInt64(0) <= li.Id) ClearNpcRetreat(cs);
            }
            var lb = npc.GetMapValue("lifespan_bonus");
            if (lb != null) { if (lb.AsInt64(long.MinValue) != lifespan) lb.SetIntValue(lifespan); }
            else npc.SetMapValue("lifespan_bonus", MsgPackNode.CreateInt(lifespan));
            if (!WriteCurrentSaveImmediately(false)) return;
            NpcConfigInfo cfg; GameDatabase.Npcs.TryGetValue(selectedNpcId, out cfg);
            lblStatus.Text = string.Format("✅ 已把【{0}】的境界改为 {1}、寿元加成 {2}，并写入 [{3}]。", cfg != null ? cfg.Name : selectedNpcId.ToString(), li.Name, lifespan, currentSlot.SlotName);
        }

        // 结束 NPC 的闭关：和游戏 NpcCultivationRetreatService.Complete 清的字段一致（但不把境界设成闭关目标层）。
        // 不清的话，换层后还挂着旧闭关：游戏一直当她在闭关（传功失败），闭关结算时还会把境界改回旧的目标层。
        private static readonly string[] NpcRetreatNullFields = { "npc_retreat_end_day", "npc_retreat_target_layer", "npc_retreat_start_units",
            "npc_retreat_base_days", "npc_retreat_end_units", "npc_retreat_talent_percent", "npc_retreat_natural_days" };
        private static readonly string[] NpcRetreatZeroFields = { "npc_retreat_acceleration_days", "npc_retreat_housing_speed_percent" };

        private static bool ClearNpcRetreat(MsgPackNode cs)
        {
            bool changed = false;
            foreach (var k in NpcRetreatNullFields)
            {
                var v = cs.GetMapValue(k);
                if (v != null && v.Kind != MsgPackKind.Nil) { cs.SetMapValue(k, CreateNil()); changed = true; }
            }
            foreach (var k in NpcRetreatZeroFields)
            {
                var v = cs.GetMapValue(k);
                if (v != null && v.Kind != MsgPackKind.Nil && v.AsInt64(0) != 0) { v.SetIntValue(0); changed = true; }
            }
            return changed;
        }

        // ---------------- 法宝：改品阶 / 加词条槽 ----------------
        private ComboBox cmbArtTier;

        private void SetArtifactTierAndWrite()
        {
            if (currentSlot == null || selectedArtifactUid < 0) { MessageBox.Show(this, "请先在左边选一件法宝。", "提示"); return; }
            int tier = cmbArtTier.SelectedIndex + 1;
            if (tier < 1) return;
            long uid = selectedArtifactUid;
            ReloadIfDiskChanged();
            var m = FindArtifactByUid(uid);
            if (m == null) return;
            if (m.GetMapValue("alchemy_crafted") == null || !m.GetMapValue("alchemy_crafted").AsBool(false))
            {
                MessageBox.Show(this, "未炼制的法宝没有品阶。", "提示"); return;
            }
            int proto = m.GetMapValue("alchemy_proto_item_id") != null ? m.GetMapValue("alchemy_proto_item_id").AsInt32(0) : 0;
            List<ProtoTier> tiers;
            if (!MiscDatabase.Protos.TryGetValue(proto, out tiers)) { MessageBox.Show(this, "找不到这件法宝的炼制原型数据。", "错误"); return; }
            var pt = tiers.FirstOrDefault(x => x.Tier == tier);
            if (pt == null) { MessageBox.Show(this, "这件法宝没有这个品阶。", "提示"); return; }
            m.SetMapValue("alchemy_tier_id", MsgPackNode.CreateInt(tier));
            var score = m.GetMapValue("alchemy_score");
            long oldScore = score != null ? score.AsInt64(0) : 0;
            long nextMin = tiers.Where(x => x.Tier == tier + 1).Select(x => x.ScoreMin).DefaultIfEmpty(long.MaxValue).First();
            // 评分：已经落在这个品阶区间就不动，否则设为该品阶最低分
            long newScore = (oldScore >= pt.ScoreMin && oldScore < nextMin) ? oldScore : pt.ScoreMin;
            m.SetMapValue("alchemy_score", MsgPackNode.CreateInt(newScore));
            var attrs = new List<MsgPackNode>();
            foreach (var a in pt.Attrs)
                attrs.Add(MsgPackNode.CreateArray(new List<MsgPackNode> { MsgPackNode.CreateInt(a.Key), MsgPackNode.CreateInt((long)Math.Round(a.Value)) }));
            m.SetMapValue("alchemy_attrs", MsgPackNode.CreateArray(attrs));
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshArtifactList();
            SelectArtifact(uid);
            lblStatus.Text = string.Format("✅ 已把法宝改为 {0}（主属性按炼制原型重设，评分 {1}），并写入 [{2}]。", TierNames[tier], newScore, currentSlot.SlotName);
        }

        // 法宝所属境界：看已有词条的配置 id（1xxxx 炼气 / 2xxxx 筑基 / 3xxxx 结丹 / 4xxxx 元婴），取不到返回 0
        private static int ArtifactAffixRealm(List<MsgPackNode> affixes)
        {
            int realm = 0;
            foreach (var af in affixes)
            {
                int cid = af.GetMapValue("config_id") != null ? af.GetMapValue("config_id").AsInt32(0) : 0;
                if (cid >= 10000 && cid < 100000) realm = Math.Max(realm, cid / 10000);
            }
            return realm;
        }

        private void AddArtifactAffixSlotAndWrite()
        {
            if (currentSlot == null || selectedArtifactUid < 0) { MessageBox.Show(this, "请先在左边选一件法宝。", "提示"); return; }
            long uid = selectedArtifactUid;
            ReloadIfDiskChanged();
            var m = FindArtifactByUid(uid);
            if (m == null) return;
            if (m.GetMapValue("alchemy_crafted") == null || !m.GetMapValue("alchemy_crafted").AsBool(false))
            {
                MessageBox.Show(this, "未炼制的法宝不能加词条。", "提示"); return;
            }
            var affixes = m.GetMapValue("alchemy_affixes");
            if (affixes == null || affixes.Kind != MsgPackKind.Array) { affixes = MsgPackNode.CreateArray(); m.SetMapValue("alchemy_affixes", affixes); }
            var existing = affixes.ArrayItems.Where(x => x.Kind == MsgPackKind.Map).ToList();
            int realm = ArtifactAffixRealm(existing);
            int cap = realm >= 1 ? Math.Min(MaxArtifactAffixes, realm + 1) : MaxArtifactAffixes;
            if (existing.Count >= MaxArtifactAffixes) { MessageBox.Show(this, string.Format("法宝最多 {0} 条词条（游戏里炼气 2 / 筑基 3 / 结丹 4 条）。", MaxArtifactAffixes), "提示"); return; }
            if (existing.Count >= cap && MessageBox.Show(this,
                    string.Format("这件是{0}法宝，游戏里{0}法宝正常最多 {1} 条词条（炼气 2 / 筑基 3 / 结丹 4）。\n\n再加一条超过了游戏正常数量，游戏可能不显示或不生效。仍然要加吗？", RealmNameOf(realm), cap),
                    "超过正常条数", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            int nextSlot = existing.Count == 0 ? 0 : existing.Max(x => x.GetMapValue("slot_index") != null ? x.GetMapValue("slot_index").AsInt32(0) : 0) + 1;
            // 默认用这件法宝第一条词条的同一种（没有就用筑基·紫·暴击率），数值取该词条最小值，之后可以在上面改
            int cid = existing.Count > 0 && existing[0].GetMapValue("config_id") != null ? existing[0].GetMapValue("config_id").AsInt32(20023) : 20023;
            AffixInfo a;
            double val = GameDatabase.Affixes.TryGetValue(cid, out a) ? a.Min : 5;
            var af = MsgPackNode.CreateMap();
            af.SetMapValue("slot_index", MsgPackNode.CreateInt(nextSlot));
            af.SetMapValue("config_id", MsgPackNode.CreateInt(cid));
            af.SetMapValue("value", MsgPackNode.CreateFloat((float)val));
            af.Parent = affixes;
            affixes.ArrayItems.Add(af);
            affixes.MarkModified();
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshArtifactList();
            SelectArtifact(uid);
            lblStatus.Text = string.Format("✅ 已给法宝加了第 {0} 条词条（先用默认词条，可以在上面改成想要的再写入），并写入 [{1}]。", existing.Count + 1, currentSlot.SlotName);
        }

        // =========================================================================
        // 8.8 关系页：游戏里三种关系是分开的
        //   道侣 / 结缘：npc_relation.dao_companion_npc_ids，主道侣 = dao_companion_npc_id
        //   同道：npc_dao_ally.npc_ids（人数上限按玩家境界：炼气3 / 筑基5 / 结丹10 / 元婴15 / 化神20）
        //         解除同道后有冷却：npc_dao_ally.release_cooldown_until_units
        //   同道助战：npc_dao_ally.assist_counts / assist_months（只是助战记录）
        //   师父 master_npc_id / 徒弟 disciple_npc_ids / 好友 friend_npc_ids
        //   洞府（小重天·仙居楼）：npc_housing.residents {房间序号: NPC}，房间数 = 仙居楼等级（homestead.levels[1]）对应 5/6/8/10/12
        //   能不能结缘 / 入住严格按游戏的名单（can_be_dao_companion / tbnpcbedroom），不提供「仍要继续」：
        //   游戏 12-27 更新起，外观未成年的角色不能入住小重天，编辑器不能成为绕过它的办法。
        // =========================================================================
        private TabControl mainTabs;
        private TabPage npcTabPage;
        private ListView lvCompanions;
        private ComboBox cmbRelFilter;
        private NumericUpDown numCompIntimacy;
        private Label lblCompSummary;
        private ComboBox cmbHouseRoom;
        private static readonly string[] HouseRoomNames = { "隐月楼", "映雪阁", "听雨楼", "栖霞院", "采薇居" };
        private const string BondVideoFilter = "有专属结缘动画的女角色";

        private Button MkBtn(string text, int x, int y, int w, bool primary = false)
        {
            var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(w, 30) };
            if (primary) { b.BackColor = ThemeGreen; b.ForeColor = Color.White; b.FlatStyle = FlatStyle.Flat; }
            return b;
        }

        private void BuildCompanionTab(TabPage tab)
        {
            var pnl = new Panel { Dock = DockStyle.Fill, Padding = new Padding(10) };
            var top = new Panel { Dock = DockStyle.Top, Height = 36 };
            var lblF = new Label { Text = "显示：", Location = new Point(2, 9), AutoSize = true };
            cmbRelFilter = new ComboBox { Location = new Point(48, 5), Width = 200, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbRelFilter.Items.AddRange(new object[] { "同道", "道侣（结缘）", "洞府住客", "师徒", "好友", "全部有关系的人", "可结同道的人（好感≥100）", BondVideoFilter });
            cmbRelFilter.SelectedIndex = 0;
            cmbRelFilter.SelectedIndexChanged += (s, e) => RefreshCompanionList();
            lblCompSummary = new Label { Location = new Point(262, 9), AutoSize = true, ForeColor = Color.FromArgb(45, 75, 110), Font = new Font(Font, FontStyle.Bold) };
            top.Controls.AddRange(new Control[] { lblF, cmbRelFilter, lblCompSummary });

            lvCompanions = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            foreach (var c in new[] { new { t = "姓名", w = 80 }, new { t = "称号", w = 100 }, new { t = "关系", w = 230 }, new { t = "好感", w = 50 }, new { t = "境界", w = 105 }, new { t = "结缘动画", w = 200 }, new { t = "位置（去哪找她）", w = 230 }, new { t = "当前天赋（✔=已解锁）", w = 360 }, new { t = "ID", w = 70 } })
                lvCompanions.Columns.Add(c.t, c.w);
            lvCompanions.SelectedIndexChanged += (s, e) =>
            {
                if (lvCompanions.SelectedItems.Count == 0) return;
                numCompIntimacy.Value = Math.Max(numCompIntimacy.Minimum, Math.Min(numCompIntimacy.Maximum, GetNpcSaveIntimacy((int)lvCompanions.SelectedItems[0].Tag)));
            };
            lvCompanions.DoubleClick += (s, e) => JumpToNpcEditor();

            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 150 };
            // 第一行：好感 / 编辑
            var lblI = new Label { Text = "好感度：", Location = new Point(2, 12), AutoSize = true };
            numCompIntimacy = new NumericUpDown { Location = new Point(60, 8), Width = 80, Minimum = -9999, Maximum = MaxIntimacy };
            var b1 = MkBtn("写入好感", 148, 5, 90, true); b1.Click += (s, e) => SetCompanionIntimacyAndWrite();
            var b2 = MkBtn("满好感(500)", 244, 5, 100); b2.Click += (s, e) => numCompIntimacy.Value = MaxIntimacy;
            var b3 = MkBtn("去编辑天赋 / 境界（也可双击）", 352, 5, 230, true); b3.BackColor = Color.FromArgb(35, 95, 165); b3.Click += (s, e) => JumpToNpcEditor();
            // 第二行：同道 / 道侣
            var lblR = new Label { Text = "关系：", Location = new Point(2, 50), AutoSize = true, Font = new Font(Font, FontStyle.Bold) };
            var b4 = MkBtn("结为同道", 60, 43, 90); b4.Click += (s, e) => SetDaoAllyAndWrite(true);
            var b5 = MkBtn("解除同道", 156, 43, 90); b5.Click += (s, e) => SetDaoAllyAndWrite(false);
            var b6 = MkBtn("结缘（加为道侣）", 264, 43, 130); b6.Click += (s, e) => SetDaoCompanionAndWrite(true);
            var b7 = MkBtn("解除结缘", 400, 43, 90); b7.Click += (s, e) => SetDaoCompanionAndWrite(false);
            var b8 = MkBtn("设为主道侣", 496, 43, 100); b8.Click += (s, e) => SetMainCompanionAndWrite();
            // 第三行：洞府
            var lblH = new Label { Text = "洞府：", Location = new Point(2, 88), AutoSize = true, Font = new Font(Font, FontStyle.Bold) };
            cmbHouseRoom = new ComboBox { Location = new Point(60, 84), Width = 210, DropDownStyle = ComboBoxStyle.DropDownList };
            var b9 = MkBtn("入住这个房间", 278, 81, 110); b9.Click += (s, e) => SetHousingAndWrite(true);
            var b10 = MkBtn("请离洞府", 394, 81, 90); b10.Click += (s, e) => SetHousingAndWrite(false);
            // 第四行：批量
            var lblB = new Label { Text = "批量：", Location = new Point(2, 126), AutoSize = true, Font = new Font(Font, FontStyle.Bold) };
            var b11 = MkBtn("当前列表全部满好感", 60, 119, 160); b11.Click += (s, e) => BatchAndWrite(true, false);
            var b12 = MkBtn("当前列表全部天赋槽解锁", 226, 119, 180); b12.Click += (s, e) => BatchAndWrite(false, true);
            var lblBn = new Label { Text = "（只作用于上面列表里显示的人；解锁只改\"是否解锁\"，不换天赋）", Location = new Point(414, 126), AutoSize = true, ForeColor = Color.FromArgb(120, 90, 40) };
            bottom.Controls.AddRange(new Control[] { lblI, numCompIntimacy, b1, b2, b3, lblR, b4, b5, b6, b7, b8, lblH, cmbHouseRoom, b9, b10, lblB, b11, b12, lblBn });

            pnl.Controls.Add(lvCompanions);
            pnl.Controls.Add(bottom);
            pnl.Controls.Add(top);
            tab.Controls.Add(pnl);
        }

        private MsgPackNode GetRelationNode()
        {
            var pm = GetPlayerModelNode();
            var r = pm != null ? pm.GetMapValue("npc_relation") : null;
            return (r != null && r.Kind == MsgPackKind.Map) ? r : null;
        }

        private MsgPackNode GetDaoAllyNode()
        {
            var pm = GetPlayerModelNode();
            var r = pm != null ? pm.GetMapValue("npc_dao_ally") : null;
            return (r != null && r.Kind == MsgPackKind.Map) ? r : null;
        }

        // 能否结缘 / 入住：只认游戏名单，查不到的一律当作不能
        private static bool CanBond(int nid)
        {
            NpcConfigInfo c;
            return GameDatabase.Npcs.TryGetValue(nid, out c) && c.CanBeDaoCompanion;
        }
        private static bool CanLiveInHouse(int nid) { return MiscDatabase.BedroomNpcs.Contains(nid); }

        private static string HouseRoomName(int r) { return r >= 0 && r < HouseRoomNames.Length ? HouseRoomNames[r] : "第 " + (r + 1) + " 间"; }

        // 仙居楼当前房间数；读不到等级时按 1 级算
        private int GetHouseRoomCount()
        {
            var pm = GetPlayerModelNode();
            var hs = pm != null ? pm.GetMapValue("homestead") : null;
            var lv = hs != null && hs.Kind == MsgPackKind.Map ? hs.GetMapValue("levels") : null;
            var v = lv != null && lv.Kind == MsgPackKind.Map ? lv.GetMapValueByInt(1) : null;
            int n;
            return MiscDatabase.HouseRoomCounts.TryGetValue(v != null ? v.AsInt32(1) : 1, out n) ? n : HouseRoomNames.Length;
        }

        private MsgPackNode GetHousingResidents(bool create)
        {
            var pm = GetPlayerModelNode();
            var h = pm != null ? pm.GetMapValue("npc_housing") : null;
            if (h == null || h.Kind != MsgPackKind.Map) return null;
            var r = h.GetMapValue("residents");
            if ((r == null || r.Kind != MsgPackKind.Map) && create) { r = MsgPackNode.CreateMap(); h.SetMapValue("residents", r); }
            return (r != null && r.Kind == MsgPackKind.Map) ? r : null;
        }

        private static List<long> ReadIdList(MsgPackNode n)
        {
            var list = new List<long>();
            if (n != null && n.Kind == MsgPackKind.Array && n.ArrayItems != null)
                foreach (var x in n.ArrayItems) list.Add(x.AsInt64(0));
            return list;
        }

        // 玩家当前境界（1 炼气 … 5 化神）
        private int GetPlayerRealm()
        {
            var c = GetCombatNode();
            var ln = c != null ? c.GetMapValue("cultivate_layer_id") : null;
            var li = ln != null ? MiscDatabase.Layers.FirstOrDefault(x => x.Id == ln.AsInt64(0)) : null;
            return li != null ? li.Realm : 0;
        }

        private int GetNpcRealm(int nid)
        {
            MsgPackNode npc;
            if (!saveNpcMap.TryGetValue(nid, out npc)) return 0;
            var cs = npc.GetMapValue("cultivation_state");
            var ln = cs != null ? cs.GetMapValue("cultivate_layer_id") : null;
            var li = ln != null ? MiscDatabase.Layers.FirstOrDefault(x => x.Id == ln.AsInt64(0)) : null;
            return li != null ? li.Realm : 0;
        }

        private int GetDaoAllyCapacity()
        {
            int realm = GetPlayerRealm();
            RealmInfo ri;
            return MiscDatabase.Realms.TryGetValue(realm, out ri) ? ri.AllyCapacity : 0;
        }

        private void RefreshCompanionList()
        {
            if (lvCompanions == null) return;
            int keep = lvCompanions.SelectedItems.Count > 0 ? (int)lvCompanions.SelectedItems[0].Tag : -1;
            var rel = GetRelationNode();
            var allyNode = GetDaoAllyNode();
            long main = rel != null && rel.GetMapValue("dao_companion_npc_id") != null ? rel.GetMapValue("dao_companion_npc_id").AsInt64(0) : 0;
            long master = rel != null && rel.GetMapValue("master_npc_id") != null ? rel.GetMapValue("master_npc_id").AsInt64(0) : 0;
            var spouses = ReadIdList(rel != null ? rel.GetMapValue("dao_companion_npc_ids") : null);
            var disciples = ReadIdList(rel != null ? rel.GetMapValue("disciple_npc_ids") : null);
            var friends = ReadIdList(rel != null ? rel.GetMapValue("friend_npc_ids") : null);
            var allies = ReadIdList(allyNode != null ? allyNode.GetMapValue("npc_ids") : null);
            var assists = allyNode != null ? allyNode.GetMapValue("assist_counts") : null;
            var housing = new Dictionary<long, int>();
            var res = GetHousingResidents(false);
            if (res != null) foreach (var kv in res.MapEntries) housing[kv.Value.AsInt64(0)] = kv.Key.AsInt32(0);

            string filter = cmbRelFilter.SelectedItem as string ?? "同道";
            IEnumerable<long> ids;
            switch (filter)
            {
                case "道侣（结缘）": ids = (main > 0 && !spouses.Contains(main) ? new List<long> { main } : new List<long>()).Concat(spouses); break;
                case "洞府住客": ids = housing.OrderBy(x => x.Value).Select(x => x.Key); break;
                case "师徒": ids = (master > 0 ? new List<long> { master } : new List<long>()).Concat(disciples); break;
                case "好友": ids = friends; break;
                case "全部有关系的人": ids = allies.Concat(spouses).Concat(housing.Keys).Concat(disciples).Concat(friends).Concat(master > 0 ? new[] { master } : new long[0]).Distinct(); break;
                case "可结同道的人（好感≥100）": ids = saveNpcMap.Keys.Where(id => GetNpcSaveIntimacy(id) >= 100 && !allies.Contains(id)).Select(id => (long)id).OrderByDescending(id => GetNpcSaveIntimacy((int)id)); break;
                case BondVideoFilter:
                    // 还没结缘的排前面（好感高的在前），已结缘的放后面，存档里还没有的放最后
                    ids = MiscDatabase.BondVideos.Select(b => (long)b.NpcId)
                        .OrderBy(id => !saveNpcMap.ContainsKey((int)id) ? 2 : (spouses.Contains(id) || id == main) ? 1 : 0)
                        .ThenByDescending(id => saveNpcMap.ContainsKey((int)id) ? GetNpcSaveIntimacy((int)id) : -99999).ToList();
                    break;
                default: ids = allies; break;
            }

            lvCompanions.BeginUpdate();
            lvCompanions.Items.Clear();
            foreach (var id in ids)
            {
                int nid = (int)id;
                NpcConfigInfo cfg; GameDatabase.Npcs.TryGetValue(nid, out cfg);
                var tags = new List<string>();
                if (allies.Contains(id)) tags.Add("同道");
                if (id == main) tags.Add("★主道侣");
                else if (spouses.Contains(id)) tags.Add("道侣");
                var ac = assists != null ? assists.GetMapValueByInt(id) : null;
                if (ac != null && ac.AsInt64(0) > 0) tags.Add("助战" + ac.AsInt64(0) + "次");
                int room;
                if (housing.TryGetValue(id, out room)) tags.Add("洞府·" + HouseRoomName(room));
                if (id == master) tags.Add("师父");
                if (disciples.Contains(id)) tags.Add("徒弟");
                if (friends.Contains(id)) tags.Add("好友");
                bool inSave = saveNpcMap.ContainsKey(nid);
                if (!inSave) tags.Add("存档里还没有（还没遇到）");
                var bv = MiscDatabase.BondVideoOf(nid);

                string realm = "—";
                MsgPackNode npc;
                if (saveNpcMap.TryGetValue(nid, out npc))
                {
                    var cs = npc.GetMapValue("cultivation_state");
                    var ln = cs != null ? cs.GetMapValue("cultivate_layer_id") : null;
                    if (ln != null) realm = MiscDatabase.LayerName(ln.AsInt64(0));
                }
                var lvi = new ListViewItem(cfg != null ? cfg.Name : ("NPC" + nid)) { Tag = nid };
                lvi.SubItems.Add(cfg != null && !string.IsNullOrEmpty(cfg.Title) ? cfg.Title : "—");
                lvi.SubItems.Add(tags.Count > 0 ? string.Join(" · ", tags) : "—");
                lvi.SubItems.Add(saveNpcMap.ContainsKey(nid) ? GetNpcSaveIntimacy(nid).ToString() : "—");
                lvi.SubItems.Add(realm);
                lvi.SubItems.Add(bv == null ? "" : "★ " + bv.Title + (string.IsNullOrEmpty(bv.Extra) ? "" : "（" + bv.Extra + "）"));
                lvi.SubItems.Add(GetNpcLocationText(nid, bv != null ? bv.InitSpaceId : 0));
                lvi.SubItems.Add(GetNpcSaveTalentsSummary(nid));
                lvi.SubItems.Add(nid.ToString());
                if (allies.Contains(id)) lvi.Font = new Font(lvCompanions.Font, FontStyle.Bold);
                if (filter == BondVideoFilter)
                {
                    if (!inSave) lvi.ForeColor = Color.Gray;
                    else if (spouses.Contains(id) || id == main) lvi.ForeColor = Color.FromArgb(180, 60, 110);
                    else if (GetNpcWorldStatus(nid) == NpcWorldStatusDead) lvi.ForeColor = Color.FromArgb(170, 40, 40);
                    else if (GetNpcSaveIntimacy(nid) >= MaxIntimacy) lvi.ForeColor = Color.FromArgb(30, 130, 60);
                }
                lvCompanions.Items.Add(lvi);
                if (nid == keep) lvi.Selected = true;
            }
            lvCompanions.EndUpdate();

            // 洞府房间下拉框
            int keepRoom = cmbHouseRoom.SelectedIndex;
            cmbHouseRoom.Items.Clear();
            int houseRooms = GetHouseRoomCount();
            for (int r = 0; r < houseRooms; r++)
            {
                long who = housing.Where(x => x.Value == r).Select(x => x.Key).FirstOrDefault();
                NpcConfigInfo wc; GameDatabase.Npcs.TryGetValue((int)who, out wc);
                cmbHouseRoom.Items.Add(string.Format("{0}　{1}", HouseRoomName(r), who > 0 ? "（" + (wc != null ? wc.Name : who.ToString()) + "）" : "（空）"));
            }
            cmbHouseRoom.SelectedIndex = keepRoom >= 0 && keepRoom < cmbHouseRoom.Items.Count ? keepRoom : 0;

            NpcConfigInfo mc; GameDatabase.Npcs.TryGetValue((int)main, out mc);
            NpcConfigInfo ms; GameDatabase.Npcs.TryGetValue((int)master, out ms);
            int cap = GetDaoAllyCapacity();
            lblCompSummary.Text = string.Format("同道 {0}/{1}　|　道侣 {2} 人（主道侣：{3}）　|　洞府 {4}/{7}　|　师父：{5}　|　徒弟 {6} 人",
                allies.Count, cap > 0 ? cap.ToString() : "?", spouses.Count, mc != null ? mc.Name : "无", housing.Count, ms != null ? ms.Name : "无", disciples.Count, houseRooms);
            if (filter == BondVideoFilter)
            {
                var bl = MiscDatabase.BondVideos.Select(b => (long)b.NpcId).ToList();
                int done = bl.Count(id => spouses.Contains(id) || id == main);
                int ready = bl.Count(id => saveNpcMap.ContainsKey((int)id) && !(spouses.Contains(id) || id == main) && GetNpcSaveIntimacy((int)id) >= MaxIntimacy);
                int unmet = bl.Count(id => !saveNpcMap.ContainsKey((int)id));
                int dead = bl.Count(id => !(spouses.Contains(id) || id == main) && GetNpcWorldStatus((int)id) == NpcWorldStatusDead);
                lblCompSummary.Text = string.Format("共 {0} 人｜已结缘 {1}（粉）｜好感满、可去结缘 {2}（绿）｜已死亡 {5}（红，先到 NPC 页复活）｜没遇到 {3}（灰）｜好感写到 {4} 后按「位置」去找她结缘",
                    bl.Count, done, ready, unmet, MaxIntimacy, dead);
            }
        }

        private int SelectedCompanionId()
        {
            if (lvCompanions.SelectedItems.Count == 0) { MessageBox.Show(this, "请先在列表里选一个人。", "提示"); return -1; }
            return (int)lvCompanions.SelectedItems[0].Tag;
        }

        private string NpcName(int nid)
        {
            NpcConfigInfo c; return GameDatabase.Npcs.TryGetValue(nid, out c) ? c.Name : nid.ToString();
        }

        private void AfterRelationWrite(string msg)
        {
            RefreshNpcListView();
            RefreshCompanionList();
            lblStatus.Text = msg + string.Format("，并写入 [{0}]。", currentSlot.SlotName);
        }

        private void SetCompanionIntimacyAndWrite()
        {
            if (currentSlot == null) return;
            int nid = SelectedCompanionId(); if (nid < 0) return;
            int v = (int)numCompIntimacy.Value;
            ReloadIfDiskChanged();
            MsgPackNode npc;
            if (!saveNpcMap.TryGetValue(nid, out npc)) { MessageBox.Show(this, "这个人不在当前存档里。", "提示"); return; }
            SetNpcIntimacyNode(npc, v);
            if (!WriteCurrentSaveImmediately(false)) return;
            AfterRelationWrite(string.Format("✅ 已把【{0}】的好感改为 {1}", NpcName(nid), v));
        }

        private void SetDaoAllyAndWrite(bool add)
        {
            if (currentSlot == null) return;
            int nid = SelectedCompanionId(); if (nid < 0) return;
            string name = NpcName(nid);
            ReloadIfDiskChanged();
            var ally = GetDaoAllyNode();
            if (ally == null) { MessageBox.Show(this, "存档里没找到同道数据（可能还没开启同道系统）。", "提示"); return; }
            var list = ally.GetMapValue("npc_ids");
            if (list == null || list.Kind != MsgPackKind.Array) { list = MsgPackNode.CreateArray(); ally.SetMapValue("npc_ids", list); }
            var ids = ReadIdList(list);
            if (add)
            {
                if (ids.Contains(nid)) { lblStatus.Text = name + " 已经是同道了。"; return; }
                if (!saveNpcMap.ContainsKey(nid)) { MessageBox.Show(this, "这个人不在当前存档里，不能结为同道。", "提示"); return; }
                int cap = GetDaoAllyCapacity();
                if (cap > 0 && ids.Count >= cap)
                {
                    MessageBox.Show(this, string.Format("同道人数已达上限（{0}/{1}）。\n游戏规则：炼气 3、筑基 5、结丹 10、元婴 15、化神 20。\n请先解除一位同道。", ids.Count, cap), "同道已满");
                    return;
                }
                var warn = new List<string>();
                int pr = GetPlayerRealm(), nr = GetNpcRealm(nid);
                if (pr > 0 && nr > pr) warn.Add("对方境界高于你（游戏里不允许）");
                if (GetNpcSaveIntimacy(nid) < 100) warn.Add("好感不足 100（游戏里会提示好感不足）");
                if (warn.Count > 0 && MessageBox.Show(this, string.Format("【{0}】在游戏里本来不能结为同道：\n• {1}\n\n仍要强行写入吗？", name, string.Join("\n• ", warn)), "提醒", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                var n = MsgPackNode.CreateInt(nid); n.Parent = list; list.ArrayItems.Add(n); list.MarkModified();
                // 清掉这个人的"解除同道冷却"
                var cd = ally.GetMapValue("release_cooldown_until_units");
                if (cd != null && cd.Kind == MsgPackKind.Map && cd.MapEntries.RemoveAll(kv => kv.Key.AsInt64(0) == nid) > 0) cd.MarkModified();
                if (!WriteCurrentSaveImmediately(false)) return;
                AfterRelationWrite(string.Format("✅ 已和【{0}】结为同道（{1}/{2}）", name, ids.Count + 1, cap));
            }
            else
            {
                if (!ids.Contains(nid)) { lblStatus.Text = name + " 不是同道。"; return; }
                if (MessageBox.Show(this, string.Format("确定和【{0}】解除同道吗？\n（游戏里解除会有一段时间不能再结同道；用编辑器解除不会加冷却）", name), "确认", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
                list.ArrayItems.RemoveAll(x => x.AsInt64(0) == nid); list.MarkModified();
                if (!WriteCurrentSaveImmediately(false)) return;
                AfterRelationWrite(string.Format("✅ 已和【{0}】解除同道", name));
            }
        }

        private void SetDaoCompanionAndWrite(bool add)
        {
            if (currentSlot == null) return;
            int nid = SelectedCompanionId(); if (nid < 0) return;
            string name = NpcName(nid);
            ReloadIfDiskChanged();
            var rel = GetRelationNode();
            if (rel == null) { MessageBox.Show(this, "存档里没找到关系数据。", "错误"); return; }
            var list = rel.GetMapValue("dao_companion_npc_ids");
            if (list == null || list.Kind != MsgPackKind.Array) { list = MsgPackNode.CreateArray(); rel.SetMapValue("dao_companion_npc_ids", list); }
            var ids = ReadIdList(list);
            if (add)
            {
                if (ids.Contains(nid)) { lblStatus.Text = name + " 已经是道侣了。"; return; }
                if (!CanBond(nid)) { MessageBox.Show(this, string.Format("游戏设定里【{0}】不能结缘，编辑器不会写入。", name), "不能结缘", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
                var bv = MiscDatabase.BondVideoOf(nid);
                if (MessageBox.Show(this, string.Format("确定和【{0}】结缘（加为道侣）吗？\n\n注意：游戏里结缘会播放结缘剧情、留下结缘影像等。用编辑器直接加只会改关系名单，没有这些剧情和影像。{1}",
                        name,
                        bv != null ? string.Format("\n\n★ {0}有专属结缘动画「{1}」。直接在这里结缘就看不到了；想看的话点「否」，只把好感写到 {2}，再进游戏对这位角色用【结缘】。", name, bv.Title, MaxIntimacy) : ""),
                        "确认结缘", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                var n = MsgPackNode.CreateInt(nid); n.Parent = list; list.ArrayItems.Add(n); list.MarkModified();
                var mn = rel.GetMapValue("dao_companion_npc_id");
                if (mn == null || mn.AsInt64(0) <= 0) rel.SetMapValue("dao_companion_npc_id", MsgPackNode.CreateInt(nid));
                if (!WriteCurrentSaveImmediately(false)) return;
                AfterRelationWrite(string.Format("✅ 已和【{0}】结缘", name));
            }
            else
            {
                if (!ids.Contains(nid)) { lblStatus.Text = name + " 不是道侣。"; return; }
                if (MessageBox.Show(this, string.Format("确定和【{0}】解除结缘吗？\n（只改关系名单；已有的结缘影像、双修记录不会删除）", name), "确认", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                list.ArrayItems.RemoveAll(x => x.AsInt64(0) == nid); list.MarkModified();
                var mn = rel.GetMapValue("dao_companion_npc_id");
                if (mn != null && mn.AsInt64(0) == nid)
                {
                    long next = list.ArrayItems.Count > 0 ? list.ArrayItems[0].AsInt64(0) : 0;
                    mn.SetIntValue(next);
                }
                if (!WriteCurrentSaveImmediately(false)) return;
                AfterRelationWrite(string.Format("✅ 已和【{0}】解除结缘", name));
            }
        }

        private void SetMainCompanionAndWrite()
        {
            if (currentSlot == null) return;
            int nid = SelectedCompanionId(); if (nid < 0) return;
            string name = NpcName(nid);
            ReloadIfDiskChanged();
            var rel = GetRelationNode();
            if (rel == null) { MessageBox.Show(this, "存档里没找到关系数据。", "错误"); return; }
            if (!ReadIdList(rel.GetMapValue("dao_companion_npc_ids")).Contains(nid))
            {
                MessageBox.Show(this, string.Format("【{0}】还不是你的道侣，只能从已结缘的人里选主道侣。", name), "提示");
                return;
            }
            if (!CanBond(nid)) { MessageBox.Show(this, string.Format("游戏设定里【{0}】不能结缘，不能设为主道侣。", name), "不能结缘", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            var mn = rel.GetMapValue("dao_companion_npc_id");
            if (mn != null && mn.AsInt64(0) == nid) { lblStatus.Text = name + " 已经是主道侣了。"; return; }
            if (mn != null) mn.SetIntValue(nid); else rel.SetMapValue("dao_companion_npc_id", MsgPackNode.CreateInt(nid));
            if (!WriteCurrentSaveImmediately(false)) return;
            AfterRelationWrite(string.Format("✅ 已把主道侣改为【{0}】", name));
        }

        private void SetHousingAndWrite(bool movein)
        {
            if (currentSlot == null) return;
            int nid = SelectedCompanionId(); if (nid < 0) return;
            string name = NpcName(nid);
            int room = cmbHouseRoom.SelectedIndex;
            ReloadIfDiskChanged();
            var res = GetHousingResidents(true);
            if (res == null) { MessageBox.Show(this, "存档里没找到洞府数据（可能还没开启小重天）。", "提示"); return; }
            if (movein)
            {
                if (room < 0) { MessageBox.Show(this, "请先选择房间。", "提示"); return; }
                if (!saveNpcMap.ContainsKey(nid)) { MessageBox.Show(this, "这个人不在当前存档里。", "提示"); return; }
                if (!CanLiveInHouse(nid)) { MessageBox.Show(this, string.Format("游戏不允许【{0}】入住小重天（没有对应的房间；12 月 27 日更新起，外观未成年的角色也不能入住），编辑器不会写入。", name), "不能入住", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
                if (GetNpcSaveIntimacy(nid) < 100 && MessageBox.Show(this, string.Format("【{0}】好感不足 100（游戏里要 100 才能邀请；好感低于 0 会自己离开）。\n仍要安排入住吗？", name), "提醒", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                var occupant = res.GetMapValueByInt(room);
                if (occupant != null && occupant.AsInt64(0) > 0 && occupant.AsInt64(0) != nid &&
                    MessageBox.Show(this, string.Format("{0}现在住着【{1}】，要换成【{2}】吗？", HouseRoomName(room), NpcName((int)occupant.AsInt64(0)), name), "确认", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
                // 同一个人只能住一间：先从别的房间移出
                if (res.MapEntries.RemoveAll(kv => kv.Value.AsInt64(0) == nid && kv.Key.AsInt32(-1) != room) > 0) res.MarkModified();
                SetIntKeyValue(res, room, MsgPackNode.CreateInt(nid));
                if (!WriteCurrentSaveImmediately(false)) return;
                AfterRelationWrite(string.Format("✅ 【{0}】已入住洞府·{1}", name, HouseRoomName(room)));
            }
            else
            {
                int n = res.MapEntries.RemoveAll(kv => kv.Value.AsInt64(0) == nid);
                if (n == 0) { lblStatus.Text = name + " 没有住在洞府里。"; return; }
                res.MarkModified();
                if (!WriteCurrentSaveImmediately(false)) return;
                AfterRelationWrite(string.Format("✅ 已请【{0}】离开洞府", name));
            }
        }

        private void BatchAndWrite(bool fullIntimacy, bool unlockSlots)
        {
            if (currentSlot == null) return;
            var ids = lvCompanions.Items.Cast<ListViewItem>().Select(x => (int)x.Tag).ToList();
            if (ids.Count == 0) { MessageBox.Show(this, "列表是空的。", "提示"); return; }
            if (MessageBox.Show(this, string.Format("确定对列表里的 {0} 个人{1}吗？", ids.Count, fullIntimacy ? "全部设为满好感(500)" : "解锁全部已有的天赋槽"), "批量操作", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            ReloadIfDiskChanged();
            int changed = 0;
            foreach (var nid in ids)
            {
                MsgPackNode npc;
                if (!saveNpcMap.TryGetValue(nid, out npc)) continue;
                if (fullIntimacy)
                {
                    if (SetNpcIntimacyNode(npc, MaxIntimacy)) changed++;
                }
                if (unlockSlots)
                {
                    var t = npc.GetMapValue("talent");
                    var slots = t != null ? t.GetMapValue("slots") : null;
                    if (slots == null || slots.Kind != MsgPackKind.Array) continue;
                    bool any = false;
                    foreach (var s in slots.ArrayItems)
                    {
                        if (s.Kind != MsgPackKind.Map) continue;
                        var u = s.GetMapValue("unlocked");
                        if (u == null) { s.SetMapValue("unlocked", MsgPackNode.CreateBool(true)); any = true; }
                        else if (!u.AsBool(false)) { u.SetBoolValue(true); any = true; }
                    }
                    if (any) changed++;
                }
            }
            if (changed == 0) { lblStatus.Text = "列表里的人都已经是这个状态了，没有需要改的。"; return; }
            if (!WriteCurrentSaveImmediately(false)) return;
            AfterRelationWrite(string.Format("✅ 批量完成：{0} 个人{1}", changed, fullIntimacy ? "设为满好感" : "解锁了天赋槽"));
        }

        private void JumpToNpcEditor()
        {
            if (lvCompanions.SelectedItems.Count == 0) { MessageBox.Show(this, "请先在列表里选一个人。", "提示"); return; }
            JumpToNpcById((int)lvCompanions.SelectedItems[0].Tag);
        }

        private void JumpToNpcById(int nid)
        {
            mainTabs.SelectedTab = npcTabPage;
            txtSearchNpc.Text = "";
            chkOnlyCompanion.Checked = false;
            chkOnlyInSave.Checked = true;
            RefreshNpcListView();
            foreach (ListViewItem it in lvNpcs.Items)
            {
                if ((int)it.Tag == nid) { it.Selected = true; it.Focused = true; it.EnsureVisible(); break; }
            }
            SelectNpc(nid);
        }

        // =========================================================================
        // 8.9 炼丹 / 炼器页
        //   丹方图鉴：pill_recipe_manual.alchemy_recipe_manual_entries {丹方ID: 记录}
        //     记录字段：recipe_id, craft_count, effect_ids(药效词条), best_grade, latest_condense_progress,
        //              toxin(丹毒), herb_stats(药材), first_recorded_at, last_crafted_at
        //     本工具只改 effect_ids / best_grade，以及补录没有的丹方；药材和丹毒不动
        //   炼丹天赋：refining_pills.rp_talent_ranks {天赋ID: 等级}
        //   丹药服用次数：refining_pills.rp_pill_use_count {丹药物品ID: 次数}
        // =========================================================================
        private ComboBox cmbRecipeFilter;
        private Label lblRecipeSummary;
        private ListView lvRecipes;
        private Label lblRecipeSel;
        // 药效槽：游戏规定一个丹方最多 4 条药效（tbconstants.alchemy ALCHEMY_MAX_EFFECTS），同一个药效可以重复出现
        private const int MaxPillEffects = 4;
        private const string PillSlotEmpty = "（空）";
        private ComboBox[] cmbPillEffectSlots;
        private Label lblPillEffectNote;
        private ComboBox cmbRecipeGrade;
        private Button btnRecipeWrite;
        private ListView lvPillTalents;
        private NumericUpDown numPillTalentRank;
        private ListView lvPillUse;
        // 丹药品级（存档 grade / best_grade）：1 玄阶、2 地阶、3 天阶、4 神阶（天阶属性 ×1.25，游戏代码 PillGrade.God = 4）
        private static readonly string[] GradeNames = { "", "玄阶", "地阶", "天阶", "神阶" };

        private void BuildAlchemyTab(TabPage tab)
        {
            var sub = new TabControl { Dock = DockStyle.Fill };
            var tRecipe = new TabPage("📜 丹方图鉴（查漏补缺）");
            var tPill = new TabPage("⚗ 炼丹等级 / 丹炉 / 天赋 / 服用次数");
            var tForge = new TabPage("⚒ 炼器");
            sub.TabPages.AddRange(new[] { tRecipe, tPill, tForge });

            // ---------- 丹方图鉴 ----------
            var top = new Panel { Dock = DockStyle.Top, Height = 34 };
            var lf = new Label { Text = "显示：", Location = new Point(4, 9), AutoSize = true };
            cmbRecipeFilter = new ComboBox { Location = new Point(48, 5), Width = 200, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbRecipeFilter.Items.AddRange(new object[] { "全部已开放丹方", "只看炼丹秘境的丹方", "未收录（全部）", "未收录 · 炼丹秘境能找到", "未收录 · 其他途径（奇遇等）", "已收录", "游戏未开放" });
            cmbRecipeFilter.SelectedIndex = 0;
            cmbRecipeFilter.SelectedIndexChanged += (s, e) => RefreshRecipeList();
            lblRecipeSummary = new Label { Location = new Point(262, 9), AutoSize = true, Font = new Font(Font, FontStyle.Bold), ForeColor = Color.FromArgb(45, 75, 110) };
            top.Controls.AddRange(new Control[] { lf, cmbRecipeFilter, lblRecipeSummary });

            lvRecipes = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            foreach (var c in new[] { new { t = "丹方", w = 100 }, new { t = "阶", w = 35 }, new { t = "五行", w = 45 }, new { t = "类别", w = 50 }, new { t = "来源", w = 90 }, new { t = "状态", w = 140 }, new { t = "最佳品级", w = 65 }, new { t = "药效词条", w = 160 }, new { t = "获取方向", w = 500 } })
                lvRecipes.Columns.Add(c.t, c.w);
            lvRecipes.SelectedIndexChanged += (s, e) => { if (lvRecipes.SelectedItems.Count > 0) SelectRecipe((int)lvRecipes.SelectedItems[0].Tag); };

            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 210 };
            lblRecipeSel = new Label { Location = new Point(4, 6), Size = new Size(1100, 22), Font = new Font(Font, FontStyle.Bold), ForeColor = Color.FromArgb(25, 65, 120), Text = "选一个丹方，可以修改它的药效词条和最佳品级；没收录的丹方可以补录进图鉴。" };
            var le = new Label { Text = "药效词条（最多 " + MaxPillEffects + " 条，同一个药效可以重复选）：", Location = new Point(4, 32), AutoSize = true };
            cmbPillEffectSlots = new ComboBox[MaxPillEffects];
            var slotCtls = new List<Control>();
            for (int si = 0; si < MaxPillEffects; si++)
            {
                slotCtls.Add(new Label { Text = "药效 " + (si + 1) + "：", Location = new Point(4, 58 + si * 30), AutoSize = true });
                var cb = new ComboBox { Location = new Point(62, 54 + si * 30), Width = 520, DropDownStyle = ComboBoxStyle.DropDownList, MaxDropDownItems = 21 };
                cb.Items.Add(PillSlotEmpty);
                foreach (var ef in PillDatabase.Effects) cb.Items.Add(ef);
                cb.SelectedIndex = 0;
                cmbPillEffectSlots[si] = cb;
                slotCtls.Add(cb);
            }
            var btnSlotClear = new Button { Text = "清空药效", Location = new Point(530, 26), Size = new Size(90, 26) };
            btnSlotClear.Click += (s, e) => { foreach (var cb in cmbPillEffectSlots) cb.SelectedIndex = 0; };
            slotCtls.Add(btnSlotClear);
            lblPillEffectNote = new Label { Location = new Point(4, 176), Size = new Size(620, 30), ForeColor = Color.FromArgb(170, 60, 30) };
            slotCtls.Add(lblPillEffectNote);
            var lg = new Label { Text = "最佳品级：", Location = new Point(640, 56), AutoSize = true };
            cmbRecipeGrade = new ComboBox { Location = new Point(712, 52), Width = 90, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbRecipeGrade.Items.AddRange(new object[] { "玄阶", "地阶", "天阶", "神阶" });
            btnRecipeWrite = new Button { Text = "写入", Location = new Point(640, 90), Size = new Size(240, 34), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font(Font, FontStyle.Bold) };
            btnRecipeWrite.Click += (s, e) => WriteRecipeEntry();
            var lnote = new Label
            {
                Location = new Point(640, 132), Size = new Size(460, 70), ForeColor = Color.FromArgb(120, 90, 40),
                Text = "只改药效词条和最佳品级；药材记录、丹毒、炼制次数保持原样（要靠自己去炼）。\r\n补录的丹方：炼制次数记 1、丹毒 0、没有药材记录。"
            };
            bottom.Controls.AddRange(new Control[] { lblRecipeSel, le, lg, cmbRecipeGrade, btnRecipeWrite, lnote });
            bottom.Controls.AddRange(slotCtls.ToArray());

            tRecipe.Padding = new Padding(6);
            tRecipe.Controls.Add(lvRecipes);
            tRecipe.Controls.Add(bottom);
            tRecipe.Controls.Add(top);

            // ---------- 炼丹 ----------
            var pnlPill = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(8) };
            if (pillGroupForMove != null)
            {
                pillGroupForMove.Location = new Point(8, 8);
                pnlPill.Controls.Add(pillGroupForMove);
            }
            var grpT = new GroupBox { Text = "炼丹天赋", Location = new Point(460, 8), Size = new Size(700, 250) };
            lvPillTalents = new ListView { Location = new Point(10, 22), Size = new Size(680, 180), View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            foreach (var c in new[] { new { t = "天赋", w = 90 }, new { t = "阶段", w = 75 }, new { t = "效果", w = 250 }, new { t = "当前等级", w = 70 }, new { t = "最高", w = 45 }, new { t = "满级效果", w = 70 }, new { t = "满级需炼丹等级", w = 70 } })
                lvPillTalents.Columns.Add(c.t, c.w);
            lvPillTalents.SelectedIndexChanged += (s, e) =>
            {
                if (lvPillTalents.SelectedItems.Count == 0) return;
                var t = (PillTalentInfo)lvPillTalents.SelectedItems[0].Tag;
                numPillTalentRank.Maximum = t.Levels.Count;
                int cur; int.TryParse(lvPillTalents.SelectedItems[0].SubItems[3].Text, out cur);
                numPillTalentRank.Value = Math.Max(0, Math.Min(t.Levels.Count, cur));
            };
            var lr = new Label { Text = "选中天赋的等级：", Location = new Point(10, 214), AutoSize = true };
            numPillTalentRank = new NumericUpDown { Location = new Point(120, 210), Width = 60, Minimum = 0, Maximum = 5 };
            var btnRank = new Button { Text = "写入", Location = new Point(190, 207), Size = new Size(90, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnRank.Click += (s, e) => SetPillTalentAndWrite(false);
            var btnRankAll = new Button { Text = "全部天赋满级", Location = new Point(290, 207), Size = new Size(120, 30) };
            btnRankAll.Click += (s, e) => SetPillTalentAndWrite(true);
            grpT.Controls.AddRange(new Control[] { lvPillTalents, lr, numPillTalentRank, btnRank, btnRankAll });

            var grpU = new GroupBox { Text = "丹药服用次数（属性丹、突破丹有服用上限，重置后可以继续吃）", Location = new Point(460, 268), Size = new Size(700, 368) };
            lvPillUse = new ListView { Location = new Point(10, 22), Size = new Size(680, 180), View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            foreach (var c in new[] { new { t = "丹药", w = 110 }, new { t = "类别", w = 50 }, new { t = "已服用", w = 60 }, new { t = "上限", w = 50 }, new { t = "已加属性", w = 150 }, new { t = "说明", w = 250 }, new { t = "物品ID", w = 70 } })
                lvPillUse.Columns.Add(c.t, c.w);
            var btnUse1 = new Button { Text = "只重置次数（可多选）", Location = new Point(10, 207), Size = new Size(190, 30), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnUse1.Click += (s, e) => ResetPillUseAndWrite(false);
            var btnUseAll = new Button { Text = "全部只重置", Location = new Point(210, 207), Size = new Size(100, 30) };
            btnUseAll.Click += (s, e) => ResetPillUseAndWrite(true);
            lblPillUseInfo = new Label { Location = new Point(320, 212), Size = new Size(370, 24), ForeColor = Color.FromArgb(45, 75, 110) };
            btnPurge1 = new Button { Text = "当作没吃过：选中的属性丹", Location = new Point(10, 243), Size = new Size(190, 30), BackColor = Color.FromArgb(170, 70, 20), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnPurge1.Click += (s, e) => PurgeAttributePillsAndWrite(false);
            btnPurgeAll = new Button { Text = "当作没吃过：全部属性丹", Location = new Point(210, 243), Size = new Size(170, 30) };
            btnPurgeAll.Click += (s, e) => PurgeAttributePillsAndWrite(true);
            var lblPurge = new Label { Text = "次数清零，并扣掉这些丹加的永久属性", Location = new Point(388, 250), AutoSize = true, ForeColor = Color.Gray };
            lblPermAttr = new Label { Location = new Point(10, 282), Size = new Size(680, 80), ForeColor = Color.FromArgb(45, 75, 110) };
            grpU.Controls.AddRange(new Control[] { lvPillUse, btnUse1, btnUseAll, lblPillUseInfo, btnPurge1, btnPurgeAll, lblPurge, lblPermAttr });
            pnlPill.Controls.AddRange(new Control[] { grpT, grpU, BuildSpecialPillGroup() });
            tPill.Controls.Add(pnlPill);

            // ---------- 炼器 ----------
            var pnlForge = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(8) };
            if (forgeGroupForMove != null)
            {
                forgeGroupForMove.Location = new Point(8, 8);
                pnlForge.Controls.Add(forgeGroupForMove);
            }
            tForge.Controls.Add(pnlForge);

            tab.Controls.Add(sub);
        }

        private MsgPackNode GetRecipeManualMap(bool create)
        {
            var pm = GetPlayerModelNode();
            if (pm == null) return null;
            var man = pm.GetMapValue("pill_recipe_manual");
            if (man == null || man.Kind != MsgPackKind.Map) return null;
            var ent = man.GetMapValue("alchemy_recipe_manual_entries");
            if ((ent == null || ent.Kind != MsgPackKind.Map) && create)
            {
                ent = MsgPackNode.CreateMap();
                man.SetMapValue("alchemy_recipe_manual_entries", ent);
            }
            return (ent != null && ent.Kind == MsgPackKind.Map) ? ent : null;
        }

        private MsgPackNode GetRefiningNode()
        {
            var pm = GetPlayerModelNode();
            var rp = pm != null ? pm.GetMapValue("refining_pills") : null;
            return (rp != null && rp.Kind == MsgPackKind.Map) ? rp : null;
        }

        private string EffectNames(MsgPackNode entry)
        {
            var ids = entry != null ? entry.GetMapValue("alchemy_recipe_manual_entry_effect_ids") : null;
            if (ids == null || ids.Kind != MsgPackKind.Array || ids.ArrayItems.Count == 0) return "";
            var names = new List<string>();
            foreach (var x in ids.ArrayItems)
            {
                var ef = PillDatabase.Effects.FirstOrDefault(e => e.Id == x.AsInt32(0));
                names.Add(ef != null ? ef.Name : x.AsString());
            }
            return string.Join("、", names);
        }

        private void RefreshAlchemyTab()
        {
            RefreshRecipeList();
            RefreshPillTalents();
            RefreshPillUse();
        }

        private void RefreshRecipeList()
        {
            if (lvRecipes == null) return;
            int keep = lvRecipes.SelectedItems.Count > 0 ? (int)lvRecipes.SelectedItems[0].Tag : -1;
            var ent = GetRecipeManualMap(false);
            string filter = cmbRecipeFilter.SelectedItem as string ?? "全部已开放丹方";
            bool mapOnly = filter == "只看炼丹秘境的丹方";
            int mapTotal = 0, mapHave = 0;
            int enabled = 0, recorded = 0;
            lvRecipes.BeginUpdate();
            lvRecipes.Items.Clear();
            foreach (var r in PillDatabase.Recipes.OrderBy(x => x.Enabled ? 0 : 1).ThenBy(x => x.Tier).ThenBy(x => x.Element).ThenBy(x => x.Id))
            {
                var e = ent != null ? ent.GetMapValueByInt(r.Id) : null;
                bool has = e != null;
                if (r.Enabled) { enabled++; if (has) recorded++; }
                bool onMap = r.Enabled && r.Source == "炼丹秘境";
                if (onMap) { mapTotal++; if (has) mapHave++; }
                if (filter == "全部已开放丹方" && !r.Enabled) continue;
                if (filter == "只看炼丹秘境的丹方" && !onMap) continue;
                if (filter == "未收录（全部）" && (!r.Enabled || has)) continue;
                if (filter == "未收录 · 炼丹秘境能找到" && (!onMap || has)) continue;
                if (filter == "未收录 · 其他途径（奇遇等）" && (!r.Enabled || has || onMap)) continue;
                if (filter == "已收录" && !has) continue;
                if (filter == "游戏未开放" && r.Enabled) continue;
                long cnt = has && e.GetMapValue("alchemy_recipe_manual_entry_craft_count") != null ? e.GetMapValue("alchemy_recipe_manual_entry_craft_count").AsInt64(0) : 0;
                int grade = has && e.GetMapValue("alchemy_recipe_manual_entry_best_grade") != null ? e.GetMapValue("alchemy_recipe_manual_entry_best_grade").AsInt32(0) : 0;
                var lvi = new ListViewItem(r.Name) { Tag = r.Id };
                lvi.SubItems.Add(r.Tier.ToString());
                lvi.SubItems.Add(PillDatabase.ElementName(r.Element));
                lvi.SubItems.Add(r.Category);
                lvi.SubItems.Add(r.Source);
                lvi.SubItems.Add(!r.Enabled ? "游戏未开放" : has ? string.Format("已收录（炼过 {0} 次）", cnt) : "❗ 未收录");
                lvi.SubItems.Add(has && grade > 0 && grade < GradeNames.Length ? GradeNames[grade] : "—");
                lvi.SubItems.Add(has ? EffectNames(e) : "");
                lvi.SubItems.Add(r.Hint);
                if (!r.Enabled) lvi.ForeColor = Color.Gray;
                else if (!has) lvi.ForeColor = Color.FromArgb(180, 70, 20);
                lvRecipes.Items.Add(lvi);
                if (r.Id == keep) lvi.Selected = true;
            }
            lvRecipes.EndUpdate();
            lblRecipeSummary.Text = mapOnly
                ? string.Format("炼丹秘境里的丹方 {0} 个，已收录 {1} 个，还差 {2} 个（橙色）", mapTotal, mapHave, mapTotal - mapHave)
                : string.Format("已开放丹方 {0} 个，已收录 {1} 个，还差 {2} 个（橙色）　|　其中炼丹秘境 {3} 个，已收录 {4} 个", enabled, recorded, enabled - recorded, mapTotal, mapHave);
        }

        private int selectedRecipeId = -1;

        private void SelectRecipe(int rid)
        {
            selectedRecipeId = rid;
            var r = PillDatabase.Recipes.FirstOrDefault(x => x.Id == rid);
            var ent = GetRecipeManualMap(false);
            var e = ent != null ? ent.GetMapValueByInt(rid) : null;
            var have = new List<int>();
            var ids = e != null ? e.GetMapValue("alchemy_recipe_manual_entry_effect_ids") : null;
            if (ids != null && ids.Kind == MsgPackKind.Array) foreach (var x in ids.ArrayItems) have.Add(x.AsInt32(0));
            var unknown = new List<int>();
            int slot = 0;
            foreach (var id in have)
            {
                var ef = PillDatabase.Effects.FirstOrDefault(x => x.Id == id);
                if (ef == null) { unknown.Add(id); continue; }
                if (slot < MaxPillEffects) cmbPillEffectSlots[slot++].SelectedItem = ef;
            }
            for (; slot < MaxPillEffects; slot++) cmbPillEffectSlots[slot].SelectedIndex = 0;
            var notes = new List<string>();
            int known = have.Count - unknown.Count;
            if (known > MaxPillEffects) notes.Add(string.Format("存档里有 {0} 条药效，超过游戏上限 {1} 条；这里只显示前 {1} 条，写入时多出来的会去掉。", known, MaxPillEffects));
            if (unknown.Count > 0) notes.Add("存档里有本工具不认识的药效 ID " + string.Join("、", unknown) + "；写入时在不超过 " + MaxPillEffects + " 条的前提下保留（排在槽里的药效后面）。");
            lblPillEffectNote.Text = string.Join("\r\n", notes);
            int grade = e != null && e.GetMapValue("alchemy_recipe_manual_entry_best_grade") != null ? e.GetMapValue("alchemy_recipe_manual_entry_best_grade").AsInt32(1) : 1;
            // 下拉框固定有玄阶/地阶/天阶/神阶；存档里比神阶还高的值临时多加一项，原样保留，不会被降级
            while (cmbRecipeGrade.Items.Count > 4) cmbRecipeGrade.Items.RemoveAt(4);
            for (int gi = 5; gi <= grade; gi++)
                cmbRecipeGrade.Items.Add((gi < GradeNames.Length ? GradeNames[gi] : ("品级 " + gi)) + "（存档原值）");
            cmbRecipeGrade.SelectedIndex = Math.Max(0, Math.Min(cmbRecipeGrade.Items.Count - 1, grade - 1));
            btnRecipeWrite.Text = e != null ? "写入药效词条和品级" : "补录到丹方图鉴";
            btnRecipeWrite.Enabled = r != null && r.Enabled;
            lblRecipeSel.Text = r == null ? "" : string.Format("【{0}】{1}阶·{2}行·{3}　{4}　获取方向：{5}", r.Name, r.Tier, PillDatabase.ElementName(r.Element), r.Category,
                e != null ? "已收录" : (r.Enabled ? "未收录" : "游戏未开放"), r.Hint);
        }

        private void WriteRecipeEntry()
        {
            if (currentSlot == null || selectedRecipeId < 0) { MessageBox.Show(this, "请先在列表里选一个丹方。", "提示"); return; }
            int rid = selectedRecipeId;
            var r = PillDatabase.Recipes.FirstOrDefault(x => x.Id == rid);
            if (r == null || !r.Enabled) { MessageBox.Show(this, "这个丹方游戏还没开放。", "提示"); return; }
            // 按槽的顺序取药效，空槽跳过；同一个药效可以出现多次
            var chosen = new List<int>();
            foreach (var cb in cmbPillEffectSlots) { var ef = cb.SelectedItem as PillEffectInfo; if (ef != null) chosen.Add(ef.Id); }
            int grade = cmbRecipeGrade.SelectedIndex + 1;
            ReloadIfDiskChanged();
            var ent = GetRecipeManualMap(true);
            if (ent == null) { MessageBox.Show(this, "存档里没找到丹方图鉴数据。", "错误"); return; }
            var e = ent.GetMapValueByInt(rid);
            bool isNew = e == null;
            if (isNew)
            {
                long now = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
                e = MsgPackNode.CreateMap();
                e.SetMapValue("alchemy_recipe_manual_entry_recipe_id", MsgPackNode.CreateInt(rid));
                e.SetMapValue("alchemy_recipe_manual_entry_craft_count", MsgPackNode.CreateInt(1));
                e.SetMapValue("alchemy_recipe_manual_entry_effect_ids", MsgPackNode.CreateArray());
                e.SetMapValue("alchemy_recipe_manual_entry_best_grade", MsgPackNode.CreateInt(grade));
                e.SetMapValue("alchemy_recipe_manual_entry_latest_condense_progress", MsgPackNode.CreateInt(0));
                e.SetMapValue("alchemy_recipe_manual_entry_toxin", MsgPackNode.CreateInt(0));
                e.SetMapValue("alchemy_recipe_manual_entry_herb_stats", MsgPackNode.CreateMap());
                e.SetMapValue("alchemy_recipe_manual_entry_first_recorded_at", MsgPackNode.CreateInt(now));
                e.SetMapValue("alchemy_recipe_manual_entry_last_crafted_at", MsgPackNode.CreateInt(now));
                SetIntKeyValue(ent, rid, e);
            }
            // 药效：按槽里的顺序写；本工具不认识的药效 ID 在不超过上限的前提下保留在后面
            var idsNode = e.GetMapValue("alchemy_recipe_manual_entry_effect_ids");
            var old = new List<int>();
            if (idsNode != null && idsNode.Kind == MsgPackKind.Array) foreach (var x in idsNode.ArrayItems) old.Add(x.AsInt32(0));
            var result = new List<int>(chosen);
            foreach (var id in old) if (result.Count < MaxPillEffects && !PillDatabase.Effects.Any(x => x.Id == id)) result.Add(id);
            if (!old.SequenceEqual(result))
                e.SetMapValue("alchemy_recipe_manual_entry_effect_ids", MsgPackNode.CreateArray(result.Select(x => MsgPackNode.CreateInt(x)).ToList()));
            var gNode = e.GetMapValue("alchemy_recipe_manual_entry_best_grade");
            if (gNode == null || gNode.AsInt32(0) != grade) e.SetMapValue("alchemy_recipe_manual_entry_best_grade", MsgPackNode.CreateInt(grade));

            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshRecipeList();
            SelectRecipe(rid);
            lblStatus.Text = string.Format("✅ {0}丹方【{1}】：药效 {2} 条、最佳品级 {3}，并写入 [{4}]。", isNew ? "已补录" : "已修改", r.Name, result.Count, grade < GradeNames.Length ? GradeNames[grade] : ("品级 " + grade), currentSlot.SlotName);
        }

        private void RefreshPillTalents()
        {
            if (lvPillTalents == null) return;
            int keep = lvPillTalents.SelectedIndices.Count > 0 ? lvPillTalents.SelectedIndices[0] : -1;
            var rp = GetRefiningNode();
            var ranks = rp != null ? rp.GetMapValue("rp_talent_ranks") : null;
            lvPillTalents.BeginUpdate();
            lvPillTalents.Items.Clear();
            foreach (var t in PillDatabase.Talents)
            {
                var v = ranks != null ? ranks.GetMapValueByInt(t.Id) : null;
                int cur = v != null ? v.AsInt32(0) : 0;
                var last = t.Levels.LastOrDefault();
                var lvi = new ListViewItem(t.Name) { Tag = t };
                lvi.SubItems.Add(t.Phase); lvi.SubItems.Add(t.Desc); lvi.SubItems.Add(cur.ToString()); lvi.SubItems.Add(t.Levels.Count.ToString());
                lvi.SubItems.Add(last != null ? last.Value : ""); lvi.SubItems.Add(last != null ? last.ReqLevel.ToString() : "");
                if (cur >= t.Levels.Count) lvi.ForeColor = Color.Gray;
                lvPillTalents.Items.Add(lvi);
            }
            lvPillTalents.EndUpdate();
            if (keep >= 0 && keep < lvPillTalents.Items.Count) lvPillTalents.Items[keep].Selected = true;
        }

        private void SetPillTalentAndWrite(bool all)
        {
            if (currentSlot == null) return;
            if (!all && lvPillTalents.SelectedItems.Count == 0) { MessageBox.Show(this, "请先选一个炼丹天赋。", "提示"); return; }
            var target = all ? null : (PillTalentInfo)lvPillTalents.SelectedItems[0].Tag;
            int rank = (int)numPillTalentRank.Value;
            ReloadIfDiskChanged();
            var rp = GetRefiningNode();
            if (rp == null) { MessageBox.Show(this, "存档里没找到炼丹数据。", "错误"); return; }
            var ranks = rp.GetMapValue("rp_talent_ranks");
            if (ranks == null || ranks.Kind != MsgPackKind.Map) { ranks = MsgPackNode.CreateMap(); rp.SetMapValue("rp_talent_ranks", ranks); }
            foreach (var t in PillDatabase.Talents)
            {
                if (!all && t != target) continue;
                int v = all ? t.Levels.Count : rank;
                var n = ranks.GetMapValueByInt(t.Id);
                if (n != null) { if (n.AsInt32(-1) != v) n.SetIntValue(v); }
                else if (v > 0) SetIntKeyValue(ranks, t.Id, MsgPackNode.CreateInt(v));
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshPillTalents();
            lblStatus.Text = all ? string.Format("✅ 已把 {0} 个炼丹天赋全部升到满级，并写入 [{1}]。", PillDatabase.Talents.Count, currentSlot.SlotName)
                                 : string.Format("✅ 已把炼丹天赋【{0}】改为 {1} 级，并写入 [{2}]。", target.Name, rank, currentSlot.SlotName);
        }

        private Label lblPillUseInfo, lblPermAttr;

        // 已学道途节点里给属性丹加的服用上限（例如【药力无穷】+3），以及来源名字
        private int AttributePillUseBonus(out string names)
        {
            var tp = GetTalentPathNode();
            var learned = tp != null ? tp.GetMapValue("talent_path_learned_nodes") : null;
            var ids = learned != null && learned.Kind == MsgPackKind.Array && learned.ArrayItems != null
                ? new HashSet<int>(learned.ArrayItems.Select(x => x.AsInt32(0))) : new HashSet<int>();
            int bonus = 0; var ns = new List<string>();
            foreach (var b in PillDatabase.UseLimitBonuses)
                if (b.SourceType == 4 && ids.Contains(b.SourceId)) { bonus += b.Value; ns.Add("【" + b.Name + "】+" + b.Value); }
            names = string.Join("、", ns);
            return bonus;
        }

        private void RefreshPillUse()
        {
            if (lvPillUse == null) return;
            var rp = GetRefiningNode();
            var use = rp != null ? rp.GetMapValue("rp_pill_use_count") : null;
            string bonusNames = "";
            int bonus = rp != null ? AttributePillUseBonus(out bonusNames) : 0;
            int full = 0;
            lvPillUse.BeginUpdate();
            lvPillUse.Items.Clear();
            var rows = new List<KeyValuePair<int, long>>();
            if (use != null && use.Kind == MsgPackKind.Map)
                rows.AddRange(use.MapEntries.Select(kv => new KeyValuePair<int, long>(kv.Key.AsInt32(0), kv.Value.AsInt64(0))));
            // 奇遇丹在 12-27 更新前没有服用上限，游戏没记次数，只有加过的属性：也列出来
            var eaten = CountPillPermEntries();
            rows.AddRange(PillDatabase.Recipes.Where(x => PillDatabase.IsAttributePill(x) && eaten.ContainsKey(x.Id) && !rows.Any(y => y.Key == x.ItemId))
                .Select(x => new KeyValuePair<int, long>(x.ItemId, 0)).ToList());
            {
                foreach (var kv in rows)
                {
                    int iid = kv.Key;
                    long used = kv.Value;
                    ItemInfo info; GameDatabase.Items.TryGetValue(iid, out info);
                    var r = PillDatabase.Recipes.FirstOrDefault(x => x.ItemId == iid);
                    bool attr = PillDatabase.IsAttributePill(r);
                    var special = PillDatabase.SpecialOf(iid);
                    if (special != null) used = SpecialPillEaten(special);
                    int itemLimit; PillDatabase.ItemUseLimits.TryGetValue(iid, out itemLimit);
                    int limit = r != null && r.MaxUse > 0 ? r.MaxUse + (attr && special == null ? bonus : 0) : r == null ? itemLimit : 0;
                    string note = r == null ? (itemLimit > 0 ? "限次物品，不吃道途加成" : "没有服用上限")
                        : r.MaxUse <= 0 ? "没有服用上限"
                        : special != null ? "奇遇丹，不吃道途加成；游戏按加过的属性算次数，只重置次数无效"
                        : attr ? (bonus > 0 ? string.Format("丹方 {0} 次 + 道途{1}", r.MaxUse, bonusNames) : string.Format("丹方 {0} 次（学道途【药力无穷】还能 +3）", r.MaxUse))
                        : "突破丹不吃道途加成";
                    if (limit > 0 && used >= limit) { note = "已吃满　" + note; full++; }
                    var lvi = new ListViewItem(info != null ? info.Name : (r != null ? r.Name : iid.ToString())) { Tag = iid };
                    lvi.SubItems.Add(r != null ? r.Category : "—");
                    lvi.SubItems.Add(used.ToString());
                    lvi.SubItems.Add(limit > 0 ? limit.ToString() : "—");
                    lvi.SubItems.Add(attr ? AttrSumText(SumPillAttrs(new HashSet<int> { r.Id })) : "");
                    lvi.SubItems.Add(note);
                    lvi.SubItems.Add(iid.ToString());
                    if (limit > 0 && used >= limit) lvi.ForeColor = Color.FromArgb(170, 60, 30);
                    lvPillUse.Items.Add(lvi);
                }
            }
            lvPillUse.EndUpdate();
            RefreshSpecialPills();
            lblPillUseInfo.Text = rp == null ? "" : string.Format("{0} 种有记录，{1} 种已吃满。", lvPillUse.Items.Count, full);

            // 丹药累计永久属性 / 总上限：总上限按 (丹方基础 5 次 + 道途加成) / 5 等比放大
            var acc = rp != null ? rp.GetMapValue("rp_perm_attr_accumulated") : null;
            var parts = new List<string>();
            foreach (var kv in PillDatabase.PermTotalCaps)
            {
                double have = 0;
                if (acc != null && acc.Kind == MsgPackKind.Map)
                    foreach (var e in acc.MapEntries) if (e.Key.AsInt32(0) == kv.Key) have = e.Value.AsDouble(0);
                long scaled = kv.Value * (PillDatabase.TotalCapScaleBase + bonus) / PillDatabase.TotalCapScaleBase;
                bool pct = PercentAttrs.Contains(kv.Key);
                parts.Add(pct ? string.Format("{0} {1:0.##}% / {2:0.##}%", GameDatabase.AttrName(kv.Key), have * 100, scaled / 10.0)
                              : string.Format("{0} {1:0.##} / {2}", GameDatabase.AttrName(kv.Key), have, scaled));
            }
            lblPermAttr.Text = rp == null ? "" : "丹药累计加的永久属性 / 配置里的总上限（游戏目前没启用总上限，超过也照样涨；只重置次数不会清掉累计值）" +
                (bonus > 0 ? "，总上限已按道途加成放大 " + (PillDatabase.TotalCapScaleBase + bonus) + "/" + PillDatabase.TotalCapScaleBase : "") + "：\r\n" + string.Join("　", parts);
        }

        // ---- 奇遇副产物：列表 / 缺的加到背包 / 直接吃满 ----
        // 已吃次数和游戏一致（RefiningPillsModel.GetPillUseCount）：丹药类 = max(记录次数, permanent_attrs 里不同的实例数)，
        // 所以 12-27 更新前吃的也算；普通物品类只看记录次数（旧版本存档进新版时游戏会按属性记录补，这里同样处理）。
        private ListView lvSpecial;
        private Label lblSpecial;
        private bool specialRefreshing;
        private readonly HashSet<int> specialUnticked = new HashSet<int>();

        private GroupBox BuildSpecialPillGroup()
        {
            var grp = new GroupBox { Text = "奇遇副产物（吃了加永久属性，有服用上限）", Location = new Point(8, 208), Size = new Size(440, 428) };
            lvSpecial = new ListView { Location = new Point(10, 22), Size = new Size(420, 262), View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, CheckBoxes = true, MultiSelect = false };
            foreach (var c in new[] { new { t = "名称", w = 108 }, new { t = "每颗加", w = 104 }, new { t = "已吃", w = 42 }, new { t = "上限", w = 42 }, new { t = "还差", w = 42 }, new { t = "背包", w = 42 } })
                lvSpecial.Columns.Add(c.t, c.w);
            lvSpecial.ItemCheck += (s, e) =>
            {
                if (specialRefreshing) return;
                var sp = (SpecialPillInfo)lvSpecial.Items[e.Index].Tag;
                if (SpecialPillEaten(sp) >= sp.Limit) { e.NewValue = CheckState.Unchecked; return; }   // 吃满的不用选
                if (e.NewValue == CheckState.Checked) specialUnticked.Remove(sp.ItemId); else specialUnticked.Add(sp.ItemId);
            };
            var bAll = new Button { Text = "没吃满的全勾上", Location = new Point(10, 290), Size = new Size(130, 28) };
            bAll.Click += (s, e) => { specialUnticked.Clear(); RefreshSpecialPills(); };
            var bNone = new Button { Text = "全不选", Location = new Point(146, 290), Size = new Size(80, 28) };
            bNone.Click += (s, e) => { foreach (var sp in PillDatabase.Specials) specialUnticked.Add(sp.ItemId); RefreshSpecialPills(); };
            var bBag = new Button { Text = "把缺的加到背包", Location = new Point(10, 324), Size = new Size(205, 32), BackColor = Color.FromArgb(22, 120, 70), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            bBag.Click += (s, e) => FillSpecialPillsAndWrite(false);
            var bEat = new Button { Text = "直接吃满（写次数和属性）", Location = new Point(224, 324), Size = new Size(205, 32), BackColor = Color.FromArgb(170, 70, 20), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            bEat.Click += (s, e) => FillSpecialPillsAndWrite(true);
            lblSpecial = new Label { Location = new Point(10, 362), Size = new Size(420, 60), ForeColor = Color.FromArgb(45, 75, 110) };
            grp.Controls.AddRange(new Control[] { lvSpecial, bAll, bNone, bBag, bEat, lblSpecial });
            return grp;
        }

        private static string SpecialSourceKey(SpecialPillInfo sp, int index)
        {
            return sp.RecipeId > 0 ? "recipe:" + sp.RecipeId + ":main:" + index : "item:" + sp.ItemId;
        }

        private long SpecialPillEaten(SpecialPillInfo sp)
        {
            var rp = GetRefiningNode();
            var use = rp != null ? rp.GetMapValue("rp_pill_use_count") : null;
            var n = use != null && use.Kind == MsgPackKind.Map ? use.GetMapValueByInt(sp.ItemId) : null;
            long recorded = Math.Max(0, n != null ? n.AsInt64(0) : 0);
            if (sp.RecipeId == 0)
            {
                var cv = rootNode != null ? rootNode.GetMapValue("contentVersion") : null;
                if (cv != null && cv.AsInt64(0) >= 8) return recorded;
            }
            var c = GetCombatNode();
            var pa = c != null ? c.GetMapValue("permanent_attrs") : null;
            if (pa == null || pa.Kind != MsgPackKind.Map) return recorded;
            string prefix = sp.RecipeId > 0 ? "recipe:" + sp.RecipeId + ":" : "item:" + sp.ItemId;
            int kind = sp.RecipeId > 0 ? 1 : 5;
            var seen = new HashSet<string>();   // 一颗加两种属性会有两条，实例键相同，只算一次
            foreach (var kv in pa.MapEntries)
            {
                if (kv.Value.Kind != MsgPackKind.Array || kv.Value.ArrayItems == null) continue;
                foreach (var e in kv.Value.ArrayItems)
                {
                    if (e.Kind != MsgPackKind.Array || e.ArrayItems == null || e.ArrayItems.Count < 5 || e.ArrayItems[0].AsInt32(0) != kind) continue;
                    if (e.ArrayItems[1].Kind != MsgPackKind.String || e.ArrayItems[2].Kind != MsgPackKind.String || e.ArrayItems[4].AsDouble(0) <= 0) continue;
                    string src = e.ArrayItems[1].StrVal;
                    if (sp.RecipeId > 0 ? src.StartsWith(prefix, StringComparison.Ordinal) : src == prefix) seen.Add(e.ArrayItems[2].StrVal);
                }
            }
            return Math.Max(recorded, seen.Count);
        }

        private static string SpecialEffectText(SpecialPillInfo sp, long times)
        {
            return string.Join("，", sp.Effects.Select(f => string.Format("{0} +{1:0.##}", GameDatabase.AttrName(f.AttrId), f.Value * times)));
        }

        private void RefreshSpecialPills()
        {
            if (lvSpecial == null) return;
            bool has = GetRefiningNode() != null;
            int full = 0;
            var left = new SortedDictionary<int, double>();
            specialRefreshing = true;
            lvSpecial.BeginUpdate();
            lvSpecial.Items.Clear();
            foreach (var sp in has ? PillDatabase.Specials : new List<SpecialPillInfo>())
            {
                long eaten = SpecialPillEaten(sp), need = Math.Max(0, sp.Limit - eaten);
                var it = new ListViewItem(sp.Name) { Tag = sp, Checked = need > 0 && !specialUnticked.Contains(sp.ItemId) };
                it.SubItems.Add(SpecialEffectText(sp, 1));
                it.SubItems.Add(eaten.ToString());
                it.SubItems.Add(sp.Limit.ToString());
                it.SubItems.Add(need > 0 ? need.ToString() : "满");
                it.SubItems.Add(GetBagItemTotal(sp.ItemId).ToString());
                if (need == 0) { it.ForeColor = Color.Gray; full++; }
                foreach (var f in sp.Effects) { double v; left.TryGetValue(f.AttrId, out v); left[f.AttrId] = v + f.Value * need; }
                lvSpecial.Items.Add(it);
            }
            lvSpecial.EndUpdate();
            specialRefreshing = false;
            string leftText = AttrSumText(new SortedDictionary<int, double>(left.Where(kv => kv.Value > 0).ToDictionary(kv => kv.Key, kv => kv.Value)));
            lblSpecial.Text = !has ? "" : string.Format("{0} 种，吃满 {1} 种。全部吃满还能加：{2}\r\n上限不吃道途【药力无穷】加成。", lvSpecial.Items.Count, full, leftText.Length > 0 ? leftText : "没有了");
        }

        // eat = true：按游戏吃丹的写法直接记次数和属性，不动背包；false：背包补到够吃满
        private void FillSpecialPillsAndWrite(bool eat)
        {
            if (currentSlot == null) return;
            var picked = lvSpecial.CheckedItems.Cast<ListViewItem>().Select(x => (SpecialPillInfo)x.Tag).ToList();
            if (picked.Count == 0) { MessageBox.Show(this, "请先在列表里勾选没吃满的副产物。", "提示"); return; }
            ReloadIfDiskChanged();
            var rp = GetRefiningNode();
            var c = GetCombatNode();
            if (rp == null || c == null || GetBagItemsNode() == null) { MessageBox.Show(this, "存档里没找到炼丹或背包数据。", "错误"); return; }

            var todo = new List<KeyValuePair<SpecialPillInfo, long>>();
            foreach (var sp in picked)
            {
                long n = sp.Limit - SpecialPillEaten(sp) - (eat ? 0 : GetBagItemTotal(sp.ItemId));
                if (n > 0) todo.Add(new KeyValuePair<SpecialPillInfo, long>(sp, n));
            }
            if (todo.Count == 0) { MessageBox.Show(this, eat ? "勾选的都已经吃满了。" : "背包里的数量已经够把勾选的吃满了，不用再加。", "提示"); return; }

            var total = new SortedDictionary<int, double>();
            foreach (var t in todo) foreach (var f in t.Key.Effects) { double v; total.TryGetValue(f.AttrId, out v); total[f.AttrId] = v + f.Value * t.Value; }
            string lines = string.Join("\r\n", todo.Select(t => string.Format("  · {0} ×{1}{2}", t.Key.Name, t.Value, eat ? "：" + SpecialEffectText(t.Key, t.Value) : "")));
            var extras = todo.Where(t => t.Key.Extra.Length > 0).Select(t => t.Key.Name + "（" + t.Key.Extra + "）").ToList();
            string msg = eat
                ? string.Format("直接把下面 {0} 种副产物记成吃满：\r\n\r\n{1}\r\n\r\n合计：{2}\r\n\r\n背包里已有的不会消耗，但吃满后就不能再吃了。{3}\r\n\r\n确定吗？", todo.Count, lines, AttrSumText(total),
                    extras.Count > 0 ? "\r\n只写永久属性，不加这些附带效果：" + string.Join("、", extras) + "。想要就改用「把缺的加到背包」，进游戏自己吃。" : "")
                : string.Format("把下面 {0} 种副产物加到背包（已扣掉背包里现有的，刚好够吃满）：\r\n\r\n{1}\r\n\r\n确定吗？", todo.Count, lines);
            if (MessageBox.Show(this, msg, eat ? "直接吃满" : "加到背包", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            foreach (var t in todo)
                if (eat) EatSpecialPillOnAst(rp, c, t.Key, t.Value); else AddSpecialPillToBagOnAst(t.Key, t.Value);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            RefreshBagListView();
            RefreshPillUse();
            lblStatus.Text = eat
                ? string.Format("✅ 已把 {0} 种奇遇副产物直接吃满（{1}），并写入 [{2}]。", todo.Count, AttrSumText(total), currentSlot.SlotName)
                : string.Format("✅ 已把 {0} 种奇遇副产物（共 {1} 颗）加到背包，并写入 [{2}]。", todo.Count, todo.Sum(t => t.Value), currentSlot.SlotName);
        }

        private void EatSpecialPillOnAst(MsgPackNode rp, MsgPackNode combat, SpecialPillInfo sp, long times)
        {
            var use = rp.GetMapValue("rp_pill_use_count");
            if (use == null || use.Kind != MsgPackKind.Map) { use = MsgPackNode.CreateMap(); rp.SetMapValue("rp_pill_use_count", use); }
            var old = use.GetMapValueByInt(sp.ItemId);
            // 丹药类：游戏取「记录次数」和「属性记录数」的较大者，两边各加 times；普通物品类补齐到同一个数
            long recorded = sp.RecipeId > 0 ? Math.Max(0, old != null ? old.AsInt64(0) : 0) : SpecialPillEaten(sp);
            SetIntKeyValue(use, sp.ItemId, MsgPackNode.CreateInt(recorded + times));

            var pa = combat.GetMapValue("permanent_attrs");
            if (pa == null || pa.Kind != MsgPackKind.Map) { pa = MsgPackNode.CreateMap(); combat.SetMapValue("permanent_attrs", pa); }
            var acc = rp.GetMapValue("rp_perm_attr_accumulated");
            if (acc == null || acc.Kind != MsgPackKind.Map) { acc = MsgPackNode.CreateMap(); rp.SetMapValue("rp_perm_attr_accumulated", acc); }
            for (long i = 0; i < times; i++)
            {
                string inst = (sp.RecipeId > 0 ? "pill:0:" : "item:0:") + Guid.NewGuid().ToString("N");
                foreach (var f in sp.Effects)
                {
                    var list = pa.GetMapValueByInt(f.AttrId);
                    if (list == null || list.Kind != MsgPackKind.Array) { list = MsgPackNode.CreateArray(); SetIntKeyValue(pa, f.AttrId, list); }
                    var e = MsgPackNode.CreateArray(new List<MsgPackNode>
                    {
                        MsgPackNode.CreateInt(sp.RecipeId > 0 ? 1 : 5), MsgPackNode.CreateString(SpecialSourceKey(sp, f.Index)), MsgPackNode.CreateString(inst),
                        MsgPackNode.CreateInt(f.AttrId), MsgPackNode.CreateFloat((float)f.Value), MsgPackNode.CreateInt(DateTime.UtcNow.Ticks), MsgPackNode.CreateString(sp.Name)
                    });
                    e.Parent = list; list.ArrayItems.Add(e); list.MarkModified();
                    if (sp.RecipeId > 0)   // 丹药累计只统计丹药类
                    {
                        var a = acc.GetMapValueByInt(f.AttrId);
                        SetIntKeyValue(acc, f.AttrId, MsgPackNode.CreateFloat((float)((a != null ? a.AsDouble(0) : 0) + f.Value)));
                    }
                }
            }
        }

        private void AddSpecialPillToBagOnAst(SpecialPillInfo sp, long count)
        {
            var info = GameDatabase.Items[sp.ItemId];
            foreach (var cell in GetBagItemsNode().ArrayItems)   // 先补进已有的那一格
            {
                if (cell.Kind != MsgPackKind.Array || cell.ArrayItems == null || cell.ArrayItems.Count < 2 || cell.ArrayItems[1].Kind != MsgPackKind.Map) continue;
                var idn = cell.ArrayItems[1].GetMapValue("item_id");
                var cnt = cell.ArrayItems[1].GetMapValue("count");
                if (idn == null || cnt == null || idn.AsInt32(0) != sp.ItemId) continue;
                long put = Math.Min(count, info.MaxPerGrid - cnt.AsInt64(0));
                if (put > 0) { cnt.SetIntValue(cnt.AsInt64(0) + put); count -= put; }
                if (count == 0) return;
            }
            AppendNewStacks(info, count, 1);
        }

        // ---- 属性丹「当作没吃过」 ----
        // 每吃一颗属性丹，游戏记三处：refining_pills.rp_pill_use_count（次数）、refining_pills.rp_perm_attr_accumulated（按属性累计）、
        // combat.permanent_attrs[属性] 里一条 [1, "recipe:丹方ID:main:0", "pill:…", 属性, 数值, 时间, 丹名]。三处一起清才算没吃过。
        private Button btnPurge1, btnPurgeAll;

        // permanent_attrs 里由丹药加的一条 → 丹方 ID；不是丹药加的返回 0
        private static int PillRecipeOfPermEntry(MsgPackNode e)
        {
            if (e == null || e.Kind != MsgPackKind.Array || e.ArrayItems == null || e.ArrayItems.Count < 5) return 0;
            if (e.ArrayItems[0].AsInt32(0) != 1 || e.ArrayItems[1].Kind != MsgPackKind.String) return 0;
            var ps = e.ArrayItems[1].StrVal.Split(':');
            int id;
            return ps.Length >= 2 && ps[0] == "recipe" && int.TryParse(ps[1], out id) ? id : 0;
        }

        // 有永久属性记录的丹方 → 条数
        private Dictionary<int, int> CountPillPermEntries()
        {
            var res = new Dictionary<int, int>();
            var c = GetCombatNode();
            var pa = c != null ? c.GetMapValue("permanent_attrs") : null;
            if (pa == null || pa.Kind != MsgPackKind.Map) return res;
            foreach (var kv in pa.MapEntries)
            {
                if (kv.Value.Kind != MsgPackKind.Array || kv.Value.ArrayItems == null) continue;
                foreach (var e in kv.Value.ArrayItems)
                {
                    int id = PillRecipeOfPermEntry(e), n;
                    if (id > 0) { res.TryGetValue(id, out n); res[id] = n + 1; }
                }
            }
            return res;
        }

        // 这些丹方一共加了多少永久属性（属性 ID → 合计）
        private SortedDictionary<int, double> SumPillAttrs(HashSet<int> recipeIds)
        {
            var sum = new SortedDictionary<int, double>();
            var c = GetCombatNode();
            var pa = c != null ? c.GetMapValue("permanent_attrs") : null;
            if (pa == null || pa.Kind != MsgPackKind.Map) return sum;
            foreach (var kv in pa.MapEntries)
            {
                if (kv.Value.Kind != MsgPackKind.Array || kv.Value.ArrayItems == null) continue;
                double v = 0; int n = 0;
                foreach (var e in kv.Value.ArrayItems) if (recipeIds.Contains(PillRecipeOfPermEntry(e))) { v += e.ArrayItems[4].AsDouble(0); n++; }
                if (n > 0) sum[kv.Key.AsInt32(0)] = v;
            }
            return sum;
        }

        private static string AttrSumText(SortedDictionary<int, double> sum)
        {
            return string.Join("，", sum.Select(kv => PercentAttrs.Contains(kv.Key) ? string.Format("{0} +{1:0.##}%", GameDatabase.AttrName(kv.Key), kv.Value * 100)
                : string.Format("{0} +{1:0.##}", GameDatabase.AttrName(kv.Key), kv.Value)));
        }

        // 从内存里的存档清掉这些属性丹（不写盘），返回删掉的属性记录条数
        private int PurgeAttributePillsOnAst(List<PillRecipeInfo> recipes)
        {
            var rids = new HashSet<int>(recipes.Select(r => r.Id));
            var iids = new HashSet<int>(recipes.Select(r => r.ItemId));
            var rp = GetRefiningNode();
            var c = GetCombatNode();
            var removed = SumPillAttrs(rids);
            // 当前生命 / 灵力单独存着，上限降了要按比例一起降，免得超过新上限
            double hpMax = AttrTotal(4), mpMax = AttrTotal(22);
            int n = 0;
            var pa = c != null ? c.GetMapValue("permanent_attrs") : null;
            if (pa != null && pa.Kind == MsgPackKind.Map)
                foreach (var kv in pa.MapEntries)
                {
                    if (kv.Value.Kind != MsgPackKind.Array || kv.Value.ArrayItems == null) continue;
                    int k = kv.Value.ArrayItems.RemoveAll(e => rids.Contains(PillRecipeOfPermEntry(e)));
                    if (k > 0) { n += k; kv.Value.MarkModified(); }
                }
            var acc = rp != null ? rp.GetMapValue("rp_perm_attr_accumulated") : null;
            if (acc != null && acc.Kind == MsgPackKind.Map)
                foreach (var kv in removed)
                {
                    var a = acc.GetMapValueByInt(kv.Key);
                    if (a != null) SetIntKeyValue(acc, kv.Key, MsgPackNode.CreateFloat((float)Math.Max(0, a.AsDouble(0) - kv.Value)));
                }
            var use = rp != null ? rp.GetMapValue("rp_pill_use_count") : null;
            if (use != null && use.Kind == MsgPackKind.Map && use.MapEntries.RemoveAll(kv => iids.Contains(kv.Key.AsInt32(0))) > 0) use.MarkModified();
            ScaleCurrentVital(1, hpMax, AttrTotal(4));
            ScaleCurrentVital(25, mpMax, AttrTotal(22));
            return n;
        }

        private double AttrTotal(int attrId) { var b = GetAttrBreakdown(attrId); return b != null ? b.Sum() : 0; }

        private void ScaleCurrentVital(int curAttrId, double oldMax, double newMax)
        {
            if (oldMax <= 0 || newMax <= 0 || newMax >= oldMax) return;
            var c = GetCombatNode();
            var b = c != null ? c.GetMapValue("base_attrs") : null;
            var cur = b != null ? b.GetMapValueByInt(curAttrId) : null;
            if (cur != null) SetIntKeyValue(b, curAttrId, MsgPackNode.CreateFloat((float)Math.Max(1, Math.Floor(cur.AsDouble(0) * newMax / oldMax))));
        }

        private void PurgeAttributePillsAndWrite(bool all)
        {
            if (currentSlot == null) return;
            var ids = new HashSet<int>((all ? lvPillUse.Items.Cast<ListViewItem>() : lvPillUse.SelectedItems.Cast<ListViewItem>()).Select(it => (int)it.Tag));
            if (ids.Count == 0) { MessageBox.Show(this, all ? "没有服用记录。" : "请先选中要清除的属性丹（可按住 Ctrl 多选）。", "提示"); return; }
            ReloadIfDiskChanged();
            var list = PillDatabase.Recipes.Where(r => ids.Contains(r.ItemId) && PillDatabase.IsAttributePill(r)).ToList();
            // 「全部」不含奇遇丹：很难再得到，各品级加的属性也一样，清了只会变弱；要清就单独选中
            int skippedQiyu = all ? list.RemoveAll(r => r.Source == "奇遇获得") : 0;
            if (list.Count == 0) { MessageBox.Show(this, "选中的都不是属性丹。这个功能只清属性丹，突破丹等请用「只重置次数」。", "提示"); return; }
            var lines = list.Select(r => string.Format("  · {0}：{1}", r.Name, AttrSumText(SumPillAttrs(new HashSet<int> { r.Id })))).ToList();
            var total = SumPillAttrs(new HashSet<int>(list.Select(r => r.Id)));
            if (MessageBox.Show(this, string.Format("把下面 {0} 种属性丹当作没吃过：服用次数清零，并扣掉它们加的永久属性。\r\n\r\n{1}\r\n\r\n合计扣掉：{2}\r\n（重新吃之前角色会变弱。果子、突破材料等其它来源的属性不动。）{3}\r\n\r\n确定吗？",
                list.Count, string.Join("\r\n", lines), AttrSumText(total).Replace("+", ""),
                skippedQiyu > 0 ? string.Format("\r\n\r\n另有 {0} 种奇遇丹没有包含（很难再得到，品级高低效果也一样）；真要清，请在列表里单独选中。", skippedQiyu) : ""), "确认清除属性丹效果", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            int n = PurgeAttributePillsOnAst(list);
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshDaoTabUI();
            RefreshPillUse();
            lblStatus.Text = string.Format("✅ 已把 {0} 种属性丹当作没吃过（扣掉 {1} 条属性：{2}），并写入 [{3}]。", list.Count, n, AttrSumText(total).Replace("+", ""), currentSlot.SlotName);
        }

        private void ResetPillUseAndWrite(bool all)
        {
            if (currentSlot == null) return;
            var ids = new HashSet<int>();
            foreach (ListViewItem it in (all ? lvPillUse.Items.Cast<ListViewItem>() : lvPillUse.SelectedItems.Cast<ListViewItem>())) ids.Add((int)it.Tag);
            if (ids.Count == 0) { MessageBox.Show(this, all ? "没有服用记录。" : "请先选中要重置的丹药（可按住 Ctrl 多选）。", "提示"); return; }
            ReloadIfDiskChanged();
            var rp = GetRefiningNode();
            var use = rp != null ? rp.GetMapValue("rp_pill_use_count") : null;
            if (use == null || use.Kind != MsgPackKind.Map) return;
            int n = use.MapEntries.RemoveAll(kv => ids.Contains(kv.Key.AsInt32(0)));
            if (n == 0) { lblStatus.Text = "没有需要重置的服用记录。"; return; }
            use.MarkModified();
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshPillUse();
            lblStatus.Text = string.Format("✅ 已重置 {0} 种丹药的服用次数，并写入 [{1}]。", n, currentSlot.SlotName);
        }

        // =========================================================================
        // 8.10 游戏难度
        //   gameworld：playerModel.game_difficulty_state.selected_difficulty_id
        //   meta.msgpack：gameDifficultyId（读档列表里显示的难度）
        //   各难度的隐藏增益不存进存档，游戏按难度 ID 实时计算
        // =========================================================================
        private static readonly string[] DifficultyNames = { "", "简单", "困难", "极难", "地狱", "灭世" };
        private static readonly string[] DifficultyDescs =
        {
            "",
            "造成所有伤害 +40%，受到所有伤害 -40%。适合体验剧情。",
            "标准档位，没有任何属性改动（游戏推荐首次游玩）。",
            "受到所有伤害 +20%，造成所有伤害 -20%。",
            "受到所有伤害 +35%，造成所有伤害 -35%；寿元不足时无法突破。",
            "受到所有伤害 +50%，造成所有伤害 -50%；寿元不足时无法突破；⚠ 死亡后角色存档会被永久删除！"
        };
        private ComboBox cmbDifficulty;
        private Label lblDifficultyInfo;

        // ===== 头像 =====
        // playerModel.player_avatar = { current_avatar_id, acquired: { 头像id: { unseen: bool } } }；unseen = true 时游戏里显示红点
        private ListView lvAvatars;
        private Label lblAvatarInfo;
        private bool avatarRefreshing;

        private GroupBox BuildAvatarGroup()
        {
            var grp = new GroupBox { Text = "🖼 头像", Location = new Point(8, 326), Size = new Size(440, 330) };
            lblAvatarInfo = new Label { Location = new Point(14, 24), Size = new Size(412, 20), ForeColor = Color.FromArgb(45, 75, 110) };
            lvAvatars = new ListView { Location = new Point(14, 46), Size = new Size(412, 200), View = View.Details, CheckBoxes = true, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
            lvAvatars.Columns.Add("头像", 120); lvAvatars.Columns.Add("游戏里怎么获得", 196); lvAvatars.Columns.Add("状态", 70);
            lvAvatars.ItemCheck += (s, e) =>
            {
                if (avatarRefreshing) return;
                var a = lvAvatars.Items[e.Index].Tag as AvatarInfo;
                if (a != null && e.NewValue != CheckState.Checked && AcquiredAvatarIds().Contains(a.Id)) e.NewValue = CheckState.Checked;   // 已有的不能去掉
            };
            var btnW = new Button { Text = "写入勾选的头像", Location = new Point(14, 254), Size = new Size(150, 30), BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btnW.Click += (s, e) => AddAvatarsAndWrite();
            var btnAll = new Button { Text = "全部勾上", Location = new Point(172, 254), Size = new Size(90, 30) };
            btnAll.Click += (s, e) => { foreach (ListViewItem it in lvAvatars.Items) it.Checked = true; };
            var btnCur = new Button { Text = "设为当前头像", Location = new Point(270, 254), Size = new Size(120, 30) };
            btnCur.Click += (s, e) => SetCurrentAvatarAndWrite();
            var note = new Label { Location = new Point(14, 290), Size = new Size(412, 34), ForeColor = Color.FromArgb(120, 90, 40), Text = "只能添加、不能删掉已有的头像。新加的头像进游戏后带红点（和正常获得一样）。「设为当前头像」要先选中一个已获得的。" };
            grp.Controls.AddRange(new Control[] { lblAvatarInfo, lvAvatars, btnW, btnAll, btnCur, note });
            return grp;
        }

        private MsgPackNode GetAvatarNode()
        {
            var pm = GetPlayerModelNode();
            var pa = pm != null && pm.Kind == MsgPackKind.Map ? pm.GetMapValue("player_avatar") : null;
            return pa != null && pa.Kind == MsgPackKind.Map ? pa : null;
        }

        private HashSet<int> AcquiredAvatarIds()
        {
            var set = new HashSet<int>();
            var pa = GetAvatarNode();
            var acq = pa != null ? pa.GetMapValue("acquired") : null;
            if (acq != null && acq.Kind == MsgPackKind.Map)
                foreach (var kv in acq.MapEntries) set.Add((int)kv.Key.AsInt64(0));
            return set;
        }

        private int CurrentAvatarId()
        {
            var pa = GetAvatarNode();
            var c = pa != null ? pa.GetMapValue("current_avatar_id") : null;
            return c != null ? c.AsInt32(0) : 0;
        }

        private void RefreshAvatarUI()
        {
            if (lvAvatars == null) return;
            var pa = GetAvatarNode();
            var got = AcquiredAvatarIds();
            int cur = CurrentAvatarId();
            int keep = lvAvatars.SelectedIndices.Count > 0 ? lvAvatars.SelectedIndices[0] : -1;
            avatarRefreshing = true;
            lvAvatars.BeginUpdate();
            lvAvatars.Items.Clear();
            foreach (var a in MiscDatabase.Avatars)
            {
                bool have = got.Contains(a.Id);
                var it = new ListViewItem(a.Name) { Tag = a, Checked = have };
                it.SubItems.Add(a.Unlock);
                it.SubItems.Add(a.Id == cur ? "★ 当前" : have ? "已获得" : "未获得");
                if (!have) it.ForeColor = Color.Gray;
                else if (a.Id == cur) it.ForeColor = Color.FromArgb(22, 120, 70);
                it.ToolTipText = a.Unlock;
                lvAvatars.Items.Add(it);
            }
            lvAvatars.EndUpdate();
            avatarRefreshing = false;
            if (keep >= 0 && keep < lvAvatars.Items.Count) lvAvatars.Items[keep].Selected = true;
            var curA = MiscDatabase.Avatars.FirstOrDefault(x => x.Id == cur);
            lblAvatarInfo.Text = pa == null ? "这个存档里没有头像数据。"
                : string.Format("已获得 {0} / {1} 个，当前使用：{2}", MiscDatabase.Avatars.Count(x => got.Contains(x.Id)), MiscDatabase.Avatars.Count, curA != null ? curA.Name : cur.ToString());
        }

        private void AddAvatarsAndWrite()
        {
            if (currentSlot == null || lvAvatars == null) return;
            var want = lvAvatars.Items.Cast<ListViewItem>().Where(x => x.Checked).Select(x => (AvatarInfo)x.Tag).ToList();
            ReloadIfDiskChanged();
            var pa = GetAvatarNode();
            if (pa == null) { MessageBox.Show(this, "这个存档里没有头像数据（player_avatar），没法写入。", "提示"); return; }
            var got = AcquiredAvatarIds();
            var add = want.Where(a => !got.Contains(a.Id)).ToList();
            if (add.Count == 0) { lblStatus.Text = "没有新勾选的头像，没有写入。"; RefreshAvatarUI(); return; }
            string msg = string.Format("要给存档添加 {0} 个头像：\n{1}\n\n（写入前会自动备份）", add.Count, string.Join("\n", add.Select(a => "• " + a.Name + "（" + a.Unlock + "）")));
            if (MessageBox.Show(this, msg, "添加头像", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            var acq = pa.GetMapValue("acquired");
            if (acq == null || acq.Kind != MsgPackKind.Map) { acq = MsgPackNode.CreateMap(); pa.SetMapValue("acquired", acq); }
            foreach (var a in add)
            {
                var v = MsgPackNode.CreateMap();
                v.SetMapValue("unseen", MsgPackNode.CreateBool(true));
                SetIntKeyValue(acq, a.Id, v);
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshAvatarUI();
            lblStatus.Text = string.Format("✅ 已添加 {0} 个头像，并写入 [{1}]。", add.Count, currentSlot.SlotName);
        }

        private void SetCurrentAvatarAndWrite()
        {
            if (currentSlot == null || lvAvatars == null) return;
            if (lvAvatars.SelectedItems.Count == 0) { MessageBox.Show(this, "请先在列表里选中一个头像。", "提示"); return; }
            var a = (AvatarInfo)lvAvatars.SelectedItems[0].Tag;
            ReloadIfDiskChanged();
            var pa = GetAvatarNode();
            if (pa == null) { MessageBox.Show(this, "这个存档里没有头像数据。", "提示"); return; }
            if (!AcquiredAvatarIds().Contains(a.Id)) { MessageBox.Show(this, "【" + a.Name + "】还没获得，先勾上它点「写入勾选的头像」。", "提示"); return; }
            if (CurrentAvatarId() == a.Id) { lblStatus.Text = "当前已经是【" + a.Name + "】。"; return; }
            var c = pa.GetMapValue("current_avatar_id");
            if (c != null && (c.Kind == MsgPackKind.Int || c.Kind == MsgPackKind.UInt)) c.SetIntValue(a.Id); else pa.SetMapValue("current_avatar_id", MsgPackNode.CreateInt(a.Id));
            if (!WriteCurrentSaveImmediately(false)) return;
            RefreshAvatarUI();
            lblStatus.Text = string.Format("✅ 当前头像改为【{0}】，并写入 [{1}]。", a.Name, currentSlot.SlotName);
        }

        private GroupBox BuildDifficultyGroup()
        {
            var grp = new GroupBox { Text = "游戏难度", Location = new Point(8, 146), Size = new Size(440, 170) };
            var l = new Label { Text = "难度：", Location = new Point(14, 30), AutoSize = true };
            cmbDifficulty = new ComboBox { Location = new Point(60, 26), Width = 160, DropDownStyle = ComboBoxStyle.DropDownList };
            for (int i = 1; i <= 5; i++) cmbDifficulty.Items.Add(i + " · " + DifficultyNames[i]);
            cmbDifficulty.SelectedIndexChanged += (s, e) =>
            {
                int id = cmbDifficulty.SelectedIndex + 1;
                if (id >= 1 && id <= 5) lblDifficultyInfo.Text = DifficultyDescs[id];
                lblDifficultyInfo.ForeColor = id == 5 ? Color.FromArgb(190, 40, 40) : Color.FromArgb(45, 75, 110);
            };
            var btn = new Button { Text = "写入难度", Location = new Point(230, 24), Size = new Size(110, 30), BackColor = ThemeGreen, ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            btn.Click += (s, e) => SetDifficultyAndWrite();
            lblDifficultyInfo = new Label { Location = new Point(14, 64), Size = new Size(412, 50) };
            var note = new Label { Location = new Point(14, 118), Size = new Size(412, 44), ForeColor = Color.FromArgb(120, 90, 40), Text = "游戏说明：五个难度内容与奖励一致，只是挑战强度与失败条件不同。改难度会同时改存档本身和读档列表里显示的难度。" };
            grp.Controls.AddRange(new Control[] { l, cmbDifficulty, btn, lblDifficultyInfo, note });
            return grp;
        }

        private void RefreshDifficultyUI()
        {
            if (cmbDifficulty == null) return;
            var pm = GetPlayerModelNode();
            var st = pm != null ? pm.GetMapValue("game_difficulty_state") : null;
            var idn = st != null ? st.GetMapValue("selected_difficulty_id") : null;
            int id = idn != null ? idn.AsInt32(2) : 2;
            cmbDifficulty.SelectedIndex = Math.Max(0, Math.Min(4, id - 1));
        }

        // 修改 meta.msgpack 里的一个整数字段（原子写入）
        private static bool UpdateMetaIntField(string metaPath, string key, long value)
        {
            if (!File.Exists(metaPath)) return false;
            try
            {
                bool enc;
                byte[] plainMeta = SimpleSaveCrypto.DecryptOrPassThrough(File.ReadAllBytes(metaPath), out enc);
                var metaNode = MsgPackNode.Parse(plainMeta);
                if (metaNode.Kind != MsgPackKind.Map) return false;
                var n = metaNode.GetMapValue(key);
                if (n != null) n.SetIntValue(value); else metaNode.SetMapValue(key, MsgPackNode.CreateInt(value));
                byte[] newPlain = metaNode.ToBytes();
                WriteFileAtomic(metaPath, enc ? SimpleSaveCrypto.Encrypt(newPlain) : newPlain);
                return true;
            }
            catch { return false; }
        }

        // 读档列表里显示的境界：旧版 meta 存文字 cultivationLevelText，结丹期版本起存层级 id cultivateLayerId；有哪个改哪个
        private static bool UpdateMetaRealm(string metaPath, LayerInfo li)
        {
            if (!File.Exists(metaPath)) return false;
            try
            {
                bool enc;
                byte[] plainMeta = SimpleSaveCrypto.DecryptOrPassThrough(File.ReadAllBytes(metaPath), out enc);
                var metaNode = MsgPackNode.Parse(plainMeta);
                if (metaNode.Kind != MsgPackKind.Map) return false;
                bool any = false;
                var t = metaNode.GetMapValue("cultivationLevelText");
                if (t != null && t.Kind == MsgPackKind.String) { metaNode.SetMapValue("cultivationLevelText", MsgPackNode.CreateString(li.Name)); any = true; }
                var n = metaNode.GetMapValue("cultivateLayerId");
                if (n != null && n.Kind != MsgPackKind.Nil) { n.SetIntValue(li.Id); any = true; }
                if (!any) return false;
                byte[] newPlain = metaNode.ToBytes();
                WriteFileAtomic(metaPath, enc ? SimpleSaveCrypto.Encrypt(newPlain) : newPlain);
                return true;
            }
            catch { return false; }
        }

        private void SetDifficultyAndWrite()
        {
            if (currentSlot == null) return;
            int id = cmbDifficulty.SelectedIndex + 1;
            if (id < 1 || id > 5) return;
            if (id == 5 && MessageBox.Show(this,
                    "【灭世】难度：死亡后角色存档会被永久删除！\n（这是游戏本身的规则，编辑器的备份在【文档\\WorldApartSaveEditor_Backups】里，但游戏删档时不会通知编辑器）\n\n确定要把这个存档改成灭世难度吗？",
                    "危险操作", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            ReloadIfDiskChanged();
            var pm = GetPlayerModelNode();
            if (pm == null) return;
            var st = pm.GetMapValue("game_difficulty_state");
            if (st == null || st.Kind != MsgPackKind.Map)
            {
                st = MsgPackNode.CreateMap();
                st.SetMapValue("selected_difficulty_id", MsgPackNode.CreateInt(id));
                st.SetMapValue("state_version", MsgPackNode.CreateInt(1));
                pm.SetMapValue("game_difficulty_state", st);
            }
            else
            {
                var idn = st.GetMapValue("selected_difficulty_id");
                if (idn != null) idn.SetIntValue(id); else st.SetMapValue("selected_difficulty_id", MsgPackNode.CreateInt(id));
            }
            if (!WriteCurrentSaveImmediately(false)) return;
            bool metaOk = UpdateMetaIntField(currentSlot.MetaPath, "gameDifficultyId", id);
            RefreshDifficultyUI();
            lblStatus.Text = string.Format("✅ 已把难度改为【{0}】，并写入 [{1}]{2}。", DifficultyNames[id], currentSlot.SlotName, metaOk ? "（含读档列表显示）" : "（读档列表信息没能更新）");
        }

        // =========================================================================
        // 8.11 一键撤销 / 存档对比 / 支持作者
        // =========================================================================
        // ---------- 一键撤销：记住本次运行里每次写入前的备份，按顺序退回 ----------
        private readonly List<KeyValuePair<string, string>> undoStack = new List<KeyValuePair<string, string>>();  // (存档 gameworld 路径, 写入前备份目录)
        private Button btnUndo;

        private void PushUndo(string gameworldPath, string backupDir)
        {
            undoStack.Add(new KeyValuePair<string, string>(gameworldPath, backupDir));
            UpdateUndoButton();
        }

        private void UpdateUndoButton()
        {
            if (btnUndo == null) return;
            int n = currentSlot == null ? 0 : undoStack.Count(x => string.Equals(x.Key, currentSlot.GameWorldPath, StringComparison.OrdinalIgnoreCase));
            btnUndo.Text = n > 0 ? string.Format("撤销上一次修改（{0}）", n) : "撤销上一次修改";
            btnUndo.Enabled = n > 0;
        }

        private void UndoLastChange()
        {
            if (currentSlot == null) return;
            int idx = undoStack.FindLastIndex(x => string.Equals(x.Key, currentSlot.GameWorldPath, StringComparison.OrdinalIgnoreCase));
            if (idx < 0) { MessageBox.Show(this, "这次打开编辑器后，还没有对这个存档做过修改。", "没有可撤销的"); return; }
            var item = undoStack[idx];
            string bgw = Path.Combine(item.Value, "gameworld.msgpack");
            string bmeta = Path.Combine(item.Value, "meta.msgpack");
            if (!File.Exists(bgw)) { MessageBox.Show(this, "找不到那次修改前的备份文件，没法撤销：\n" + item.Value, "错误"); undoStack.RemoveAt(idx); UpdateUndoButton(); return; }
            if (MessageBox.Show(this, string.Format("把存档 [{0}] 退回到上一次修改之前的状态吗？\n（现在的状态会先另存一份备份，不会丢）", currentSlot.SlotName), "撤销", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            isWritingDisk = true;
            try
            {
                CreateAutoBackup(currentSlot);   // 撤销前的状态也留一份
                WriteFileAtomic(currentSlot.GameWorldPath, File.ReadAllBytes(bgw));
                if (File.Exists(bmeta)) WriteFileAtomic(currentSlot.MetaPath, File.ReadAllBytes(bmeta));
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "撤销失败（存档没有被改动）：\n" + ex.Message, "错误");
                return;
            }
            finally { isWritingDisk = false; }
            undoStack.RemoveAt(idx);
            LoadSelectedSlot(false);
            UpdateUndoButton();
            lblStatus.Text = string.Format("↶ 已撤销上一次修改，存档 [{0}] 回到了修改前的状态。", currentSlot.SlotName);
        }

        // ---------- 存档对比 ----------
        private ComboBox cmbCmpA, cmbCmpB;
        private TextBox txtCmpFilter;
        private CheckBox chkCmpIgnoreNoise;
        private ListView lvCmp;
        private Label lblCmpSummary;
        private const int CmpMaxRows = 5000;
        private static readonly string[] CmpNoiseKeys = { "chat", "Chat", "timestamp", "Summary", "summary", "_at", "online_seconds", "cursor", "history", "History", "episode", "Episode", "memoria", "Messages", "seen", "visited", "cooldown", "_time", "Time", "_day", "_month", "fog", "strokes", "seed" };

        private void BuildCompareTab(TabPage tab)
        {
            var pnl = new Panel { Dock = DockStyle.Fill, Padding = new Padding(10) };
            var top = new Panel { Dock = DockStyle.Top, Height = 112 };
            var intro = new Label
            {
                Location = new Point(2, 4), Size = new Size(1100, 20), ForeColor = Color.FromArgb(45, 75, 110),
                Text = "选两个存档，列出它们之间哪些数值不一样。用法：在游戏里做一件事前后各存一次档，再拿来对比，就能找到这件事改了存档的哪里。"
            };
            var la = new Label { Text = "存档 A（之前）：", Location = new Point(2, 36), AutoSize = true };
            cmbCmpA = new ComboBox { Location = new Point(110, 32), Width = 470, DropDownStyle = ComboBoxStyle.DropDownList };
            var ba = MkBtn("浏览…", 588, 30, 70); ba.Click += (s, e) => BrowseCompareFile(cmbCmpA);
            var lb = new Label { Text = "存档 B（之后）：", Location = new Point(2, 70), AutoSize = true };
            cmbCmpB = new ComboBox { Location = new Point(110, 66), Width = 470, DropDownStyle = ComboBoxStyle.DropDownList };
            var bb = MkBtn("浏览…", 588, 64, 70); bb.Click += (s, e) => BrowseCompareFile(cmbCmpB);
            var bgo = MkBtn("开始对比", 672, 30, 120, true); bgo.Height = 64; bgo.Click += (s, e) => RunCompare();
            chkCmpIgnoreNoise = new CheckBox { Text = "忽略杂项（聊天记录、时间、冷却、迷雾、浏览记录等）", Location = new Point(806, 36), AutoSize = true, Checked = true };
            var lf = new Label { Text = "筛选：", Location = new Point(806, 70), AutoSize = true };
            txtCmpFilter = new TextBox { Location = new Point(850, 66), Width = 200 };
            txtCmpFilter.TextChanged += (s, e) => ApplyCompareFilter();
            top.Controls.AddRange(new Control[] { intro, la, cmbCmpA, ba, lb, cmbCmpB, bb, bgo, chkCmpIgnoreNoise, lf, txtCmpFilter });

            lvCmp = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false };
            lvCmp.Columns.Add("变化", 60); lvCmp.Columns.Add("位置", 560); lvCmp.Columns.Add("A（之前）", 240); lvCmp.Columns.Add("B（之后）", 240);
            lblCmpSummary = new Label { Dock = DockStyle.Bottom, Height = 26, TextAlign = ContentAlignment.MiddleLeft, Font = new Font(Font, FontStyle.Bold), ForeColor = Color.FromArgb(45, 75, 110) };
            pnl.Controls.Add(lvCmp); pnl.Controls.Add(lblCmpSummary); pnl.Controls.Add(top);
            tab.Controls.Add(pnl);
            tab.Enter += (s, e) => FillCompareCombos();
        }

        private void FillCompareCombos()
        {
            foreach (var cb in new[] { cmbCmpA, cmbCmpB })
            {
                var keep = cb.SelectedItem;
                var extra = cb.Items.Cast<object>().Where(x => !(x is SaveSlotEntry) || !cmbSlots.Items.Contains(x)).ToList();
                cb.Items.Clear();
                foreach (var x in cmbSlots.Items) cb.Items.Add(x);
                foreach (var x in extra) if (!cb.Items.Contains(x)) cb.Items.Add(x);
                if (keep != null && cb.Items.Contains(keep)) cb.SelectedItem = keep;
            }
            if (cmbCmpB.SelectedIndex < 0 && currentSlot != null && cmbCmpB.Items.Contains(currentSlot)) cmbCmpB.SelectedItem = currentSlot;
            if (cmbCmpA.SelectedIndex < 0 && cmbCmpA.Items.Count > 1) cmbCmpA.SelectedIndex = cmbCmpB.SelectedIndex == 0 ? 1 : 0;
        }

        private void BrowseCompareFile(ComboBox target)
        {
            using (var ofd = new OpenFileDialog { Title = "选择存档文件 gameworld.msgpack（也可以选备份里的）", Filter = "存档 (gameworld.msgpack)|gameworld.msgpack|所有文件 (*.*)|*.*" })
            {
                string docs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "WorldApartSaveEditor_Backups");
                if (Directory.Exists(docs)) ofd.InitialDirectory = docs;
                if (ofd.ShowDialog(this) != DialogResult.OK) return;
                var entry = ReadSlotEntry(Path.GetDirectoryName(ofd.FileName), ofd.FileName);
                entry.SlotName = Path.GetFileName(Path.GetDirectoryName(ofd.FileName));
                target.Items.Add(entry);
                target.SelectedItem = entry;
            }
        }

        private class CmpRow { public string Kind; public string Path; public string A; public string B; }
        private List<CmpRow> cmpRows = new List<CmpRow>();

        private static MsgPackNode LoadSaveTree(string path)
        {
            bool enc;
            return MsgPackNode.Parse(SimpleSaveCrypto.DecryptOrPassThrough(File.ReadAllBytes(path), out enc));
        }

        private void RunCompare()
        {
            var a = cmbCmpA.SelectedItem as SaveSlotEntry;
            var b = cmbCmpB.SelectedItem as SaveSlotEntry;
            if (a == null || b == null) { MessageBox.Show(this, "请选好两个存档。", "提示"); return; }
            if (a.GameWorldPath == b.GameWorldPath) { MessageBox.Show(this, "两个选的是同一个存档。", "提示"); return; }
            Cursor = Cursors.WaitCursor;
            try
            {
                var ta = LoadSaveTree(a.GameWorldPath);
                var tb = LoadSaveTree(b.GameWorldPath);
                cmpRows = new List<CmpRow>();
                DiffNodes(ta, tb, "", chkCmpIgnoreNoise.Checked);
                ApplyCompareFilter();
            }
            catch (Exception ex) { MessageBox.Show(this, "对比失败：\n" + ex.Message, "错误"); }
            finally { Cursor = Cursors.Default; }
        }

        private static bool SameRaw(MsgPackNode a, MsgPackNode b)
        {
            if (a.SourceBuffer == null || b.SourceBuffer == null || a.IsModified || b.IsModified) return false;
            if (a.RawLength != b.RawLength) return false;
            for (int i = 0; i < a.RawLength; i++)
                if (a.SourceBuffer[a.RawOffset + i] != b.SourceBuffer[b.RawOffset + i]) return false;
            return true;
        }

        private static string KeyText(MsgPackNode k)
        {
            if (k.Kind == MsgPackKind.String) return k.StrVal;
            return k.AsString() ?? k.Kind.ToString();
        }

        private string ShortValue(MsgPackNode n)
        {
            if (n == null) return "（无）";
            switch (n.Kind)
            {
                case MsgPackKind.Nil: return "nil";
                case MsgPackKind.Bool: return n.BoolVal ? "是" : "否";
                case MsgPackKind.Int: return n.IntVal.ToString();
                case MsgPackKind.UInt: return n.UIntVal.ToString();
                case MsgPackKind.Float:
                case MsgPackKind.Double: return n.FloatVal.ToString("0.####");
                case MsgPackKind.String: return n.StrVal.Length > 60 ? n.StrVal.Substring(0, 60) + "…" : n.StrVal;
                case MsgPackKind.Map:
                    {
                        // 小的 Map 直接展开，方便看；带名字的东西给出名字
                        var id = n.GetMapValue("npcCfgId") ?? n.GetMapValue("item_id");
                        if (id != null)
                        {
                            NpcConfigInfo c; ItemInfo it;
                            if (n.GetMapValue("npcCfgId") != null && GameDatabase.Npcs.TryGetValue(id.AsInt32(0), out c)) return "{NPC " + c.Name + "}";
                            if (GameDatabase.Items.TryGetValue(id.AsInt32(0), out it)) return "{" + it.Name + " ×" + (n.GetMapValue("count") != null ? n.GetMapValue("count").AsString() : "?") + "}";
                        }
                        return "{" + n.MapEntries.Count + " 项}";
                    }
                case MsgPackKind.Array:
                    {
                        if (n.ArrayItems.Count <= 8 && n.ArrayItems.All(x => x.Kind == MsgPackKind.Int || x.Kind == MsgPackKind.UInt || x.Kind == MsgPackKind.String))
                            return "[" + string.Join(",", n.ArrayItems.Select(x => x.AsString())) + "]";
                        if (n.ArrayItems.Count == 2 && n.ArrayItems[1].Kind == MsgPackKind.Map) return ShortValue(n.ArrayItems[1]);
                        return "[" + n.ArrayItems.Count + " 项]";
                    }
                default: return n.Kind.ToString();
            }
        }

        // 给路径加上人能看懂的名字：npcs 下的 UUID 换成 NPC 名字，背包格子带上物品名
        private string LabelForChild(MsgPackNode parentPathNode, string key, MsgPackNode a, MsgPackNode b, string parentPath)
        {
            var probe = a ?? b;
            if (probe != null && probe.Kind == MsgPackKind.Map)
            {
                var id = probe.GetMapValue("npcCfgId");
                NpcConfigInfo c;
                if (id != null && GameDatabase.Npcs.TryGetValue(id.AsInt32(0), out c)) return "[" + c.Name + "]";
            }
            if (probe != null && probe.Kind == MsgPackKind.Array && probe.ArrayItems.Count == 2 && probe.ArrayItems[1].Kind == MsgPackKind.Map)
            {
                var iid = probe.ArrayItems[1].GetMapValue("item_id");
                ItemInfo it;
                if (iid != null && GameDatabase.Items.TryGetValue(iid.AsInt32(0), out it)) return "[" + key + "·" + it.Name + "]";
            }
            return null;
        }

        // 路径跟 NPC 有关时，把数字 ID 换成 "ID(名字)"
        private static string WithNpcName(string path, string v)
        {
            if (path.IndexOf("npc", StringComparison.OrdinalIgnoreCase) < 0 && path.IndexOf("resident", StringComparison.OrdinalIgnoreCase) < 0 && path.IndexOf("master", StringComparison.OrdinalIgnoreCase) < 0 && path.IndexOf("disciple", StringComparison.OrdinalIgnoreCase) < 0) return v;
            int id; NpcConfigInfo c;
            if (int.TryParse(v, out id) && GameDatabase.Npcs.TryGetValue(id, out c)) return v + "(" + c.Name + ")";
            return v;
        }

        private static string NpcIdsText(string path, IEnumerable<string> ids)
        {
            return string.Join(",", ids.Select(x => WithNpcName(path, x)));
        }

        private void AddCmp(string kind, string path, MsgPackNode a, MsgPackNode b)
        {
            if (cmpRows.Count >= CmpMaxRows) return;
            cmpRows.Add(new CmpRow { Kind = kind, Path = path.TrimStart('.'), A = a == null ? "（无）" : WithNpcName(path, ShortValue(a)), B = b == null ? "（无）" : WithNpcName(path, ShortValue(b)) });
        }

        private static bool IsNoiseKey(string key)
        {
            foreach (var n in CmpNoiseKeys) if (key.IndexOf(n, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        private void DiffNodes(MsgPackNode a, MsgPackNode b, string path, bool ignoreNoise)
        {
            if (cmpRows.Count >= CmpMaxRows) return;
            if (SameRaw(a, b)) return;
            if (a.Kind == MsgPackKind.Map && b.Kind == MsgPackKind.Map)
            {
                var bmap = new Dictionary<string, MsgPackNode>();
                foreach (var kv in b.MapEntries) bmap[KeyText(kv.Key)] = kv.Value;
                var seen = new HashSet<string>();
                foreach (var kv in a.MapEntries)
                {
                    string k = KeyText(kv.Key);
                    seen.Add(k);
                    if (ignoreNoise && IsNoiseKey(k)) continue;
                    MsgPackNode bv;
                    bmap.TryGetValue(k, out bv);
                    string label = LabelForChild(a, k, kv.Value, bv, path) ?? ((kv.Key.Kind == MsgPackKind.String) ? "." + k : "[" + k + "]");
                    if (label.StartsWith("[") && !label.StartsWith("[" + k)) label = "." + label;
                    string p = path + label;
                    if (bv == null) AddCmp("删除", p, kv.Value, null);
                    else DiffNodes(kv.Value, bv, p, ignoreNoise);
                }
                foreach (var kv in b.MapEntries)
                {
                    string k = KeyText(kv.Key);
                    if (seen.Contains(k) || (ignoreNoise && IsNoiseKey(k))) continue;
                    string label = LabelForChild(b, k, null, kv.Value, path) ?? ((kv.Key.Kind == MsgPackKind.String) ? "." + k : "[" + k + "]");
                    if (label.StartsWith("[") && !label.StartsWith("[" + k)) label = "." + label;
                    AddCmp("新增", path + label, null, kv.Value);
                }
                return;
            }
            if (a.Kind == MsgPackKind.Array && b.Kind == MsgPackKind.Array)
            {
                // 纯数字/文字的小数组：整体比较，显示成一行
                bool scalar = a.ArrayItems.Concat(b.ArrayItems).All(x => x.Kind == MsgPackKind.Int || x.Kind == MsgPackKind.UInt || x.Kind == MsgPackKind.String || x.Kind == MsgPackKind.Bool);
                if (scalar)
                {
                    var sa = a.ArrayItems.Select(x => x.AsString() ?? x.BoolVal.ToString()).ToList();
                    var sb = b.ArrayItems.Select(x => x.AsString() ?? x.BoolVal.ToString()).ToList();
                    var added = sb.Except(sa).ToList(); var removed = sa.Except(sb).ToList();
                    if (added.Count == 0 && removed.Count == 0 && sa.Count == sb.Count) { if (!sa.SequenceEqual(sb)) AddCmp("改变", path + "（顺序变化）", a, b); return; }
                    cmpRows.Add(new CmpRow { Kind = "改变", Path = path.TrimStart('.'), A = "共 " + sa.Count + " 项" + (removed.Count > 0 ? "，少了 " + NpcIdsText(path, removed.Take(20)) : ""), B = "共 " + sb.Count + " 项" + (added.Count > 0 ? "，多了 " + NpcIdsText(path, added.Take(20)) : "") });
                    return;
                }
                int n = Math.Max(a.ArrayItems.Count, b.ArrayItems.Count);
                for (int i = 0; i < n; i++)
                {
                    var av = i < a.ArrayItems.Count ? a.ArrayItems[i] : null;
                    var bv = i < b.ArrayItems.Count ? b.ArrayItems[i] : null;
                    string label = LabelForChild(a, i.ToString(), av, bv, path) ?? "[" + i + "]";
                    string p = path + label;
                    if (av == null) AddCmp("新增", p, null, bv);
                    else if (bv == null) AddCmp("删除", p, av, null);
                    else DiffNodes(av, bv, p, ignoreNoise);
                }
                return;
            }
            // 标量或类型不同
            string va = ShortValue(a), vb = ShortValue(b);
            if (va != vb || a.Kind != b.Kind) AddCmp("改变", path, a, b);
        }

        private void ApplyCompareFilter()
        {
            if (lvCmp == null) return;
            string kw = (txtCmpFilter.Text ?? "").Trim();
            lvCmp.BeginUpdate();
            lvCmp.Items.Clear();
            int shown = 0;
            foreach (var r in cmpRows)
            {
                if (kw.Length > 0 && r.Path.IndexOf(kw, StringComparison.OrdinalIgnoreCase) < 0 && r.A.IndexOf(kw, StringComparison.OrdinalIgnoreCase) < 0 && r.B.IndexOf(kw, StringComparison.OrdinalIgnoreCase) < 0) continue;
                var lvi = new ListViewItem(r.Kind);
                lvi.SubItems.Add(r.Path); lvi.SubItems.Add(r.A); lvi.SubItems.Add(r.B);
                lvi.ForeColor = r.Kind == "新增" ? Color.FromArgb(30, 120, 60) : r.Kind == "删除" ? Color.FromArgb(180, 50, 40) : Color.FromArgb(40, 60, 90);
                lvCmp.Items.Add(lvi);
                shown++;
            }
            lvCmp.EndUpdate();
            lblCmpSummary.Text = cmpRows.Count == 0 ? "两个存档（在当前设置下）没有差异，或还没开始对比。"
                : string.Format("共 {0} 处不同{1}，当前显示 {2} 处。", cmpRows.Count, cmpRows.Count >= CmpMaxRows ? "（太多了，只列前 " + CmpMaxRows + " 处）" : "", shown);
        }

        // ---------- 支持作者 ----------
        private void BuildDonateTab(TabPage tab)
        {
            var pnl = new Panel { Dock = DockStyle.Fill, BackColor = Color.White, Padding = new Padding(30) };
            var title = new Label { Text = "支持作者", Location = new Point(30, 24), AutoSize = true, Font = new Font("Microsoft YaHei UI", 16f, FontStyle.Bold), ForeColor = ThemeInk };
            var text = new Label
            {
                Location = new Point(30, 70), Size = new Size(760, 80), ForeColor = Color.FromArgb(50, 58, 70), Font = new Font("Microsoft YaHei UI", 10.5f),
                Text = "这个修改器免费使用。如果它帮到了你，可以扫下面的码请作者喝杯茶，完全自愿。\r\n修改器与《不问凡尘》官方无关，请支持正版游戏。"
            };
            var pic = new PictureBox { Location = new Point(30, 160), Size = new Size(320, 320), SizeMode = PictureBoxSizeMode.Zoom, BorderStyle = BorderStyle.FixedSingle, BackColor = Color.White };
            var hint = new Label { Location = new Point(370, 160), Size = new Size(420, 320), ForeColor = Color.FromArgb(120, 90, 40), Font = new Font("Microsoft YaHei UI", 10f) };
            // 收款码只认编译时打包进 exe 的 donate_qr.png，不读外部文件，防止被人换图
            Image img = null;
            try
            {
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("donate_qr.png"))
                    if (s != null) img = Image.FromStream(new MemoryStream(ReadAllStream(s)));
            }
            catch { img = null; }
            pic.Image = img;
            hint.Text = (img != null ? "这是马来西亚国家二维码（DuitNow），用 Touch 'n Go 或马来西亚任何银行 / 电子钱包 App 都能扫，谢谢支持！" : "（这个版本没有打包收款码）") +
                string.Format("\r\n\r\n作者：{0}\r\n官方发布地址：{1}\r\n\r\n只有从上面这个地址下载的才是原版。如果你是花钱买到的，或者这里的收款码、地址跟官方页面不一样，说明被人改过。", AuthorName, OfficialUrl);
            pnl.Controls.AddRange(new Control[] { title, text, pic, hint });
            tab.Controls.Add(pnl);
        }

        private static byte[] ReadAllStream(Stream s)
        {
            using (var ms = new MemoryStream()) { s.CopyTo(ms); return ms.ToArray(); }
        }

        // =========================================================================
        // 8.12 适配的游戏版本
        //   修改器的内置数据和存档格式是按下面这个游戏版本做的；游戏更新后可能需要更新修改器
        // =========================================================================
        public const string AuthorName = "Mastin-Ng";
        public const string OfficialUrl = "https://github.com/Mastin-Ng/WorldApartSaveEditor";
        public const string SteamAppId = "4209920";
        public const long TargetSteamBuild = 27700988;
        public const string TargetGameDate = "2026-12-27";
        public const string TargetSaveVersion = "2.0.0";
        public const long TargetContentVersion = 8;   // Build 27700988 新存档实测为 8

        private long installedSteamBuild = -1;
        private string installedGameDate = "";

        // 在所有 Steam 库里找 appmanifest_4209920.acf，读出 buildid 和更新时间
        private void DetectInstalledGameVersion()
        {
            try
            {
                var libs = new List<string>();
                string steam = null;
                try
                {
                    using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam"))
                        if (k != null) steam = (k.GetValue("SteamPath") as string);
                }
                catch { }
                if (string.IsNullOrEmpty(steam)) steam = @"C:\Program Files (x86)\Steam";
                steam = steam.Replace('/', '\\');
                libs.Add(Path.Combine(steam, "steamapps"));
                string vdf = Path.Combine(steam, "steamapps", "libraryfolders.vdf");
                if (File.Exists(vdf))
                    foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(vdf), "\"path\"\\s+\"([^\"]+)\""))
                        libs.Add(Path.Combine(m.Groups[1].Value.Replace("\\\\", "\\"), "steamapps"));
                foreach (var lib in libs.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    string acf = Path.Combine(lib, "appmanifest_" + SteamAppId + ".acf");
                    if (!File.Exists(acf)) continue;
                    string txt = File.ReadAllText(acf);
                    var b = System.Text.RegularExpressions.Regex.Match(txt, "\"buildid\"\\s+\"(\\d+)\"");
                    var u = System.Text.RegularExpressions.Regex.Match(txt, "\"LastUpdated\"\\s+\"(\\d+)\"");
                    if (b.Success) installedSteamBuild = long.Parse(b.Groups[1].Value);
                    if (u.Success) installedGameDate = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(long.Parse(u.Groups[1].Value)).ToLocalTime().ToString("yyyy-MM-dd");
                    break;
                }
            }
            catch { }
        }

        private string VersionHeaderText()
        {
            string t = string.Format("适配游戏 Build {0}（{1}）", TargetSteamBuild, TargetGameDate);
            if (installedSteamBuild > 0 && installedSteamBuild != TargetSteamBuild)
                t += string.Format("　⚠ 你的游戏是 Build {0}（{1}），游戏已更新，部分功能可能不准", installedSteamBuild, installedGameDate);
            return t;
        }

        // 读档后检查存档格式
        private string CheckSaveVersion()
        {
            try
            {
                if (currentSlot == null || rootNode == null) return null;
                var cv = rootNode.GetMapValue("contentVersion");
                string metaVer = null;
                if (File.Exists(currentSlot.MetaPath))
                {
                    bool enc;
                    var meta = MsgPackNode.Parse(SimpleSaveCrypto.DecryptOrPassThrough(File.ReadAllBytes(currentSlot.MetaPath), out enc));
                    var v = meta.GetMapValue("version");
                    if (v != null) metaVer = v.AsString();
                }
                var problems = new List<string>();
                if (metaVer != null && metaVer != TargetSaveVersion) problems.Add("存档格式 " + metaVer + "（修改器按 " + TargetSaveVersion + " 做的）");
                // 比修改器老的存档没关系（游戏读档时会自动迁移），只有比修改器新的才提示
                if (cv != null && cv.AsInt64(-1) > TargetContentVersion) problems.Add("内容版本 " + cv.AsInt64(-1) + "（修改器按 " + TargetContentVersion + " 做的）");
                return problems.Count == 0 ? null : "⚠ 这个存档的" + string.Join("、", problems) + "，可能是新版游戏的存档，修改前请先备份。";
            }
            catch { return null; }
        }

        // =========================================================================
        // 9. 备份、还原与写入（只写选中的存档；原子写入；备份放在云同步目录之外）
        // =========================================================================
        private const int MaxTimedBackupsPerSlot = 20;

        // 备份目录：文档\WorldApartSaveEditor_Backups\<存档ID>\<槽位名>
        // 不能放在存档目录里：那里整个被 Steam 云同步，备份会占满云空间
        private static string GetBackupRoot(SaveSlotEntry slot)
        {
            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            string storageName = "unknown";
            try
            {
                string slotsRoot = Path.GetDirectoryName(slot.SlotFolder);
                string storageRoot = Path.GetDirectoryName(slotsRoot);
                if (!string.IsNullOrEmpty(storageRoot)) storageName = Path.GetFileName(storageRoot);
            }
            catch { }
            return Path.Combine(docs, "WorldApartSaveEditor_Backups", storageName, slot.SlotName);
        }

        private static void CopySlotFilesTo(SaveSlotEntry slot, string dir)
        {
            Directory.CreateDirectory(dir);
            File.Copy(slot.GameWorldPath, Path.Combine(dir, "gameworld.msgpack"), true);
            if (File.Exists(slot.MetaPath))
                File.Copy(slot.MetaPath, Path.Combine(dir, "meta.msgpack"), true);
        }

        private string CreateAutoBackup(SaveSlotEntry slot)
        {
            string backupRoot = GetBackupRoot(slot);
            Directory.CreateDirectory(backupRoot);

            // 第一次修改这个槽位前的原始状态，永久保留
            string initBackupDir = Path.Combine(backupRoot, "backup_initial");
            if (!Directory.Exists(initBackupDir))
                CopySlotFilesTo(slot, initBackupDir);

            // 每次写入前的状态，按时间命名，只保留最近 MaxTimedBackupsPerSlot 份
            string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss_fff");
            string timedDir = Path.Combine(backupRoot, "backup_" + stamp);
            CopySlotFilesTo(slot, timedDir);

            try
            {
                var timed = Directory.GetDirectories(backupRoot, "backup_2*")
                    .OrderByDescending(d => Path.GetFileName(d), StringComparer.Ordinal)
                    .Skip(MaxTimedBackupsPerSlot)
                    .ToList();
                foreach (var old in timed)
                    Directory.Delete(old, true);
            }
            catch { }

            return timedDir;
        }

        private void ManualBackupCurrentSlot()
        {
            if (currentSlot == null) return;
            try
            {
                string bdir = Path.Combine(GetBackupRoot(currentSlot), "manual_backup_" + DateTime.Now.ToString("yyyyMMdd_HHmmss"));
                CopySlotFilesTo(currentSlot, bdir);
                lblStatus.Text = "已手动备份当前存档至：" + bdir;
                MessageBox.Show(this, "存档已成功备份至：\n" + bdir, "备份成功", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "备份失败：\n" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RestoreFromBackup()
        {
            if (currentSlot == null) return;
            string backupRoot = GetBackupRoot(currentSlot);
            using (var ofd = new OpenFileDialog())
            {
                ofd.Title = "选择要还原的备份文件 gameworld.msgpack";
                ofd.Filter = "备份存档 (gameworld.msgpack)|gameworld.msgpack";
                ofd.InitialDirectory = Directory.Exists(backupRoot) ? backupRoot : currentSlot.SlotFolder;

                if (ofd.ShowDialog(this) != DialogResult.OK) return;
                if (MessageBox.Show(this, string.Format("确定要用选中的备份覆盖存档 [{0}] 吗？\n（覆盖前会先把现在的存档再备份一次）", currentSlot.SlotName),
                        "确认还原", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

                isWritingDisk = true;
                try
                {
                    CreateAutoBackup(currentSlot);
                    WriteFileAtomic(currentSlot.GameWorldPath, File.ReadAllBytes(ofd.FileName));
                    string bMeta = Path.Combine(Path.GetDirectoryName(ofd.FileName), "meta.msgpack");
                    if (File.Exists(bMeta))
                        WriteFileAtomic(currentSlot.MetaPath, File.ReadAllBytes(bMeta));
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "还原失败：\n" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                finally
                {
                    isWritingDisk = false;
                }

                LoadSelectedSlot(false);
                MessageBox.Show(this, "已成功从备份还原存档！", "还原成功", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        // 原子写入：先写临时文件，再整体替换。写到一半崩溃/断电也不会留下半个坏存档
        private static void WriteFileAtomic(string path, byte[] data)
        {
            string tmp = path + ".editor_tmp";
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(data, 0, data.Length);
                fs.Flush(true);
            }
            if (File.Exists(path))
                File.Replace(tmp, path, null);
            else
                File.Move(tmp, path);
        }

        // 游戏 meta 里的 saveTime / accessTime 单位是【毫秒】（13 位数）。写成秒会显示成 1970 年
        private static void UpdateMetaTimestamps(string metaPath, long nowUnixMs)
        {
            if (!File.Exists(metaPath)) return;
            try
            {
                bool enc;
                byte[] rawMeta = File.ReadAllBytes(metaPath);
                byte[] plainMeta = SimpleSaveCrypto.DecryptOrPassThrough(rawMeta, out enc);
                var metaNode = MsgPackNode.Parse(plainMeta);
                if (metaNode.Kind != MsgPackKind.Map) return;

                var st = metaNode.GetMapValue("saveTime");
                if (st != null) st.SetIntValue(nowUnixMs);
                var at = metaNode.GetMapValue("accessTime");
                if (at != null) at.SetIntValue(nowUnixMs);

                byte[] newPlain = metaNode.ToBytes();
                byte[] newOut = enc ? SimpleSaveCrypto.Encrypt(newPlain) : newPlain;
                WriteFileAtomic(metaPath, newOut);
            }
            catch { }
        }

        private static bool IsGameRunning()
        {
            try
            {
                return System.Diagnostics.Process.GetProcessesByName("WorldApart").Length > 0;
            }
            catch
            {
                return false;
            }
        }

        // 只写入当前选中的这一个存档。返回是否成功
        private bool WriteCurrentSaveImmediately(bool showPopup)
        {
            if (currentSlot == null || rootNode == null) return false;

            if (!warnedGameRunning && IsGameRunning())
            {
                warnedGameRunning = true;
                var r = MessageBox.Show(this,
                    "检测到游戏正在运行。\n\n" +
                    "游戏开着时改存档，游戏下次自动存档 / 手动存档可能会把你的修改覆盖掉。\n" +
                    "最稳妥的做法是先关掉游戏再改。\n\n" +
                    "如果继续：写入后请马上在游戏里【读取这个存档】(" + currentSlot.SlotName + ")。\n\n" +
                    "确定继续写入吗？（本次运行不再提醒）",
                    "游戏正在运行", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (r != DialogResult.Yes)
                {
                    lblStatus.Text = "已取消写入。修改还在内存里，关掉游戏后点【保存到选中存档】即可写入。";
                    return false;
                }
            }

            isWritingDisk = true;
            try
            {
                Cursor = Cursors.WaitCursor;
                string backupDir = CreateAutoBackup(currentSlot);

                byte[] newPlainBytes = rootNode.ToBytes();
                // 写回前自检：能重新解析，才写
                MsgPackNode.Parse(newPlainBytes);
                byte[] outBytes = currentWasEncrypted ? SimpleSaveCrypto.Encrypt(newPlainBytes) : newPlainBytes;

                WriteFileAtomic(currentSlot.GameWorldPath, outBytes);
                long nowUnixMs = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
                UpdateMetaTimestamps(currentSlot.MetaPath, nowUnixMs);

                lastKnownDiskWriteUtc = File.GetLastWriteTimeUtc(currentSlot.GameWorldPath);
                PushUndo(currentSlot.GameWorldPath, backupDir);

                lblStatus.Text = string.Format("{0} 已写入存档 [{1}]，原档已备份。",
                    DateTime.Now.ToString("HH:mm:ss"), currentSlot.SlotName);

                if (showPopup)
                {
                    MessageBox.Show(this,
                        string.Format("修改已写入！\n\n• 存档：{0} ({1})\n• 写入前的备份：\n  {2}\n\n打开游戏读取这个存档即可生效。",
                            currentSlot.SlotName, currentSlot.CharacterName, backupDir),
                        "保存成功", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                return true;
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "写入存档时发生错误（存档没有被改动）：\n" + ex.Message, "写入失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                try { ReloadCurrentSlotFromDisk(); RefreshDaoTabUI(); RefreshNpcListView(); } catch { }
                return false;
            }
            finally
            {
                isWritingDisk = false;
                Cursor = Cursors.Default;
            }
        }
    }

    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            GameDatabase.LoadEmbedded();

            if (args != null && args.Length > 0 && args[0] == "--selftest")
            {
                RunSelfTest();
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }

        private static void RunSelfTest()
        {
            Console.WriteLine("Loaded Talents: " + GameDatabase.Talents.Count);
            Console.WriteLine("Loaded NPCs: " + GameDatabase.Npcs.Count);
            Console.WriteLine("Loaded DaoPath Nodes: " + GameDatabase.DaoNodes.Count);
            Console.WriteLine("SELFTEST_V2.0_OK");
        }
    }
}
