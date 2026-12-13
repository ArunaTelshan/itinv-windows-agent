using System.Buffers.Binary;
using System.IO.Compression;
using System.Numerics;

namespace ItInv.Agent.Remote;

/// <summary>
/// The RDP-style screen protocol (helper to viewer, binary WebSocket messages, little-endian):
///   1 RESET   [1][width u16][height u16]                       the viewer clears its screen (black) and its picture cache
///   2 UPDATE  [2][seq u32][pointer x i16][pointer y i16][pointer visible u8][ops length u32][ops][deflated pixels]
///             ops: 1 COPY [sx sy dx dy w h, u16 each]          copy inside what the viewer shows (window moves)
///                  2 REF  [tile x u16][tile y u16][slot u16]    a picture the viewer already holds in that cache slot
///                  3 NEW  [tile x u16][tile y u16][slot u16]    the next tile from the pixels, kept in that slot
///             pixels: every NEW tile in order, BGR, each byte minus the one to its left (first column: the one above),
///             all deflated together (raw deflate: the browser's DecompressionStream('deflate-raw')). The viewer
///             answers each update with {"t":"ack","n":seq}.
///   3 POINTER [3][hot x u16][hot y u16][width u16][height u16][deflated RGBA]
/// Tiles are 64x64 (smaller at the right and bottom edges). The helper keeps a copy of exactly what the viewer shows,
/// so only tiles that differ from it are sent, and it decides which cache slot each new picture goes to (oldest
/// first), so both ends always agree without asking.
/// </summary>
internal sealed class Encoder
{
    public const int TileSize = 64;
    public const int Slots = 2048;
    /// <summary>New pixels per update at most (before deflate): a big change goes out as several updates, top first.</summary>
    private const int MaxPixels = 1536 * 1024;

    public int Width { get; private set; }

    /// <summary>
    /// Colour depth of new tiles (quality): 0xFF = all 24 bits (Best quality), 0xF8 = 15 bits (Balanced), 0xF0 = 12 bits
    /// (Fastest). Fewer colours make the same picture compress several times smaller; text stays sharp, only smooth
    /// gradients and photos get banding. Part of each tile's hash, so the cache never mixes depths.
    /// </summary>
    public byte Mask { get; set; } = 0xFF;
    public int Height { get; private set; }
    private int _tw, _th;
    private byte[] _cur = [], _view = [], _pix = [];
    private bool[] _dirty = [];
    private bool _anyDirty;
    private readonly List<(int sx, int sy, int dx, int dy, int w, int h)> _moves = [];
    private readonly Dictionary<ulong, int> _byHash = [];
    private readonly ulong[] _slotHash = new ulong[Slots];
    private readonly long[] _slotUsed = new long[Slots];
    private int _filled;
    private long _clock;
    private uint _seq;
    private int _px, _py;
    private bool _pv, _pointerMoved;
    private byte[]? _shape;

    public void Init(int width, int height)
    {
        Width = width; Height = height;
        _tw = (width + TileSize - 1) / TileSize; _th = (height + TileSize - 1) / TileSize;
        _cur = new byte[width * height * 4];
        _view = new byte[width * height * 4];
        _pix = new byte[width * height * 3];
        _dirty = new bool[_tw * _th];
        Reset();
    }

    /// <summary>Start again from a black screen and an empty cache (send <see cref="ResetMessage"/> first).</summary>
    public void Reset()
    {
        Array.Clear(_view);
        _byHash.Clear(); _filled = 0; _clock = 0;
        Array.Fill(_dirty, true); _anyDirty = true;
        _moves.Clear();
        _pointerMoved = true;
    }

    public byte[] ResetMessage()
    {
        var m = new byte[5];
        m[0] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(m.AsSpan(1), (ushort)Width);
        BinaryPrimitives.WriteUInt16LittleEndian(m.AsSpan(3), (ushort)Height);
        return m;
    }

    public bool HasWork => _anyDirty || _moves.Count > 0 || _pointerMoved;

    /// <summary>Copy a changed area (left, top, right, bottom) from the captured surface into the mirror.</summary>
    public unsafe void CopyIn(byte* src, int pitch, int l, int t, int r, int b)
    {
        l = Math.Max(0, l); t = Math.Max(0, t); r = Math.Min(Width, r); b = Math.Min(Height, b);
        if (r <= l || b <= t) return;
        fixed (byte* cur = _cur)
            for (int y = t; y < b; y++)
                Buffer.MemoryCopy(src + y * pitch + l * 4, cur + (y * Width + l) * 4, (r - l) * 4, (r - l) * 4);
        MarkDirty(l, t, r, b);
    }

    private void MarkDirty(int l, int t, int r, int b)
    {
        for (int ty = t / TileSize; ty <= (b - 1) / TileSize && ty < _th; ty++)
            for (int tx = l / TileSize; tx <= (r - 1) / TileSize && tx < _tw; tx++) _dirty[ty * _tw + tx] = true;
        _anyDirty = true;
    }

    public void Move(int sx, int sy, int dx, int dy, int w, int h)
    {
        if (w <= 0 || h <= 0 || sx < 0 || sy < 0 || dx < 0 || dy < 0 || sx + w > Width || dx + w > Width || sy + h > Height || dy + h > Height) return;
        _moves.Add((sx, sy, dx, dy, w, h));
    }

    public void SetPointer(int x, int y, bool visible)
    {
        if (x == _px && y == _py && visible == _pv) return;
        _px = x; _py = y; _pv = visible; _pointerMoved = true;
    }

    public void SetShape(byte[] rgba, int w, int h, int hotX, int hotY)
    {
        byte[] packed = Deflate(rgba, rgba.Length, CompressionLevel.Optimal);
        var m = new byte[9 + packed.Length];
        m[0] = 3;
        BinaryPrimitives.WriteUInt16LittleEndian(m.AsSpan(1), (ushort)Math.Clamp(hotX, 0, w));
        BinaryPrimitives.WriteUInt16LittleEndian(m.AsSpan(3), (ushort)Math.Clamp(hotY, 0, h));
        BinaryPrimitives.WriteUInt16LittleEndian(m.AsSpan(5), (ushort)w);
        BinaryPrimitives.WriteUInt16LittleEndian(m.AsSpan(7), (ushort)h);
        packed.CopyTo(m, 9);
        _shape = m;
    }

    /// <summary>A new pointer shape to send, once.</summary>
    public byte[]? TakeShape()
    {
        var s = _shape;
        _shape = null;
        return s;
    }

    /// <summary>The next update, or null when nothing differs from what the viewer shows.</summary>
    public byte[]? Build(out uint seq)
    {
        seq = 0;
        var ops = new MemoryStream();
        Span<byte> op = stackalloc byte[13];
        int pixLen = 0, count = 0;
        foreach (var (sx, sy, dx, dy, w, h) in _moves)
        {
            CopyRect(_view, sx, sy, dx, dy, w, h);
            op[0] = 1;
            BinaryPrimitives.WriteUInt16LittleEndian(op[1..], (ushort)sx); BinaryPrimitives.WriteUInt16LittleEndian(op[3..], (ushort)sy);
            BinaryPrimitives.WriteUInt16LittleEndian(op[5..], (ushort)dx); BinaryPrimitives.WriteUInt16LittleEndian(op[7..], (ushort)dy);
            BinaryPrimitives.WriteUInt16LittleEndian(op[9..], (ushort)w); BinaryPrimitives.WriteUInt16LittleEndian(op[11..], (ushort)h);
            ops.Write(op);
            MarkDirty(dx, dy, dx + w, dy + h);   // checked below against the screen
            count++;
        }
        _moves.Clear();
        if (_anyDirty)
        {
            _anyDirty = false;
            for (int i = 0; i < _dirty.Length; i++)
            {
                if (!_dirty[i]) continue;
                if (pixLen > MaxPixels) { _anyDirty = true; break; }   // the rest in the next update
                _dirty[i] = false;
                int tx = i % _tw, ty = i / _tw, x = tx * TileSize, y = ty * TileSize, w = Math.Min(TileSize, Width - x), h = Math.Min(TileSize, Height - y);
                if (SameTile(x, y, w, h)) continue;            // flicker, or already right after a copy
                ulong hash = Hash(x, y, w, h);
                if (_byHash.TryGetValue(hash, out int slot))
                {
                    op[0] = 2;
                    _slotUsed[slot] = ++_clock;
                }
                else
                {
                    op[0] = 3;
                    slot = TakeSlot(hash);
                    pixLen = Filter(x, y, w, h, pixLen);
                }
                BinaryPrimitives.WriteUInt16LittleEndian(op[1..], (ushort)tx);
                BinaryPrimitives.WriteUInt16LittleEndian(op[3..], (ushort)ty);
                BinaryPrimitives.WriteUInt16LittleEndian(op[5..], (ushort)slot);
                ops.Write(op[..7]);
                for (int r = 0; r < h; r++) Buffer.BlockCopy(_cur, ((y + r) * Width + x) * 4, _view, ((y + r) * Width + x) * 4, w * 4);
                count++;
            }
        }
        if (count == 0 && !_pointerMoved) return null;
        _pointerMoved = false;
        byte[] packed = pixLen > 0 ? Deflate(_pix, pixLen, pixLen > 512 * 1024 ? CompressionLevel.Fastest : CompressionLevel.Optimal) : [];
        int opLen = (int)ops.Length;
        var msg = new byte[14 + opLen + packed.Length];
        seq = ++_seq;
        msg[0] = 2;
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(1), seq);
        BinaryPrimitives.WriteInt16LittleEndian(msg.AsSpan(5), (short)Math.Clamp(_px, short.MinValue, short.MaxValue));
        BinaryPrimitives.WriteInt16LittleEndian(msg.AsSpan(7), (short)Math.Clamp(_py, short.MinValue, short.MaxValue));
        msg[9] = (byte)(_pv ? 1 : 0);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(10), (uint)opLen);
        ops.GetBuffer().AsSpan(0, opLen).CopyTo(msg.AsSpan(14));
        packed.CopyTo(msg, 14 + opLen);
        return msg;
    }

    private void CopyRect(byte[] buf, int sx, int sy, int dx, int dy, int w, int h)
    {
        var tmp = new byte[w * 4 * h];
        for (int r = 0; r < h; r++) Buffer.BlockCopy(buf, ((sy + r) * Width + sx) * 4, tmp, r * w * 4, w * 4);
        for (int r = 0; r < h; r++) Buffer.BlockCopy(tmp, r * w * 4, buf, ((dy + r) * Width + dx) * 4, w * 4);
    }

    private bool SameTile(int x, int y, int w, int h)
    {
        for (int r = 0; r < h; r++)
        {
            int o = ((y + r) * Width + x) * 4;
            if (!_cur.AsSpan(o, w * 4).SequenceEqual(_view.AsSpan(o, w * 4))) return false;
        }
        return true;
    }

    /// <summary>64-bit hash of a tile (xxHash64-style rounds over the BGRA rows).</summary>
    private ulong Hash(int x, int y, int w, int h)
    {
        const ulong P1 = 11400714785074694791UL, P2 = 14029467366897019727UL, P3 = 1609587929392839161UL;
        ulong v = P3 ^ (ulong)(w * 131 + h) ^ ((ulong)Mask << 40);
        for (int r = 0; r < h; r++)
        {
            var row = _cur.AsSpan(((y + r) * Width + x) * 4, w * 4);
            int i = 0;
            for (; i + 8 <= row.Length; i += 8) v = BitOperations.RotateLeft(v ^ (BinaryPrimitives.ReadUInt64LittleEndian(row[i..]) * P2), 31) * P1;
            for (; i < row.Length; i += 4) v = BitOperations.RotateLeft(v ^ (BinaryPrimitives.ReadUInt32LittleEndian(row[i..]) * P1), 23) * P2;
        }
        v ^= v >> 33; v *= P2; v ^= v >> 29; v *= P3; v ^= v >> 32;
        return v;
    }

    private int TakeSlot(ulong hash)
    {
        int s;
        if (_filled < Slots) s = _filled++;
        else
        {
            s = 0;
            for (int i = 1; i < Slots; i++) if (_slotUsed[i] < _slotUsed[s]) s = i;
            _byHash.Remove(_slotHash[s]);
        }
        _slotHash[s] = hash; _slotUsed[s] = ++_clock; _byHash[hash] = s;
        return s;
    }

    /// <summary>Append one tile, filtered, to the pixel buffer; returns the new length.</summary>
    private int Filter(int x, int y, int w, int h, int n)
    {
        var b = _cur; var o = _pix; int stride = Width * 4; int m = Mask;
        for (int r = 0; r < h; r++)
        {
            int row = ((y + r) * Width + x) * 4;
            for (int c = 0; c < w; c++)
            {
                int p = row + c * 4;
                if (c > 0) { o[n++] = (byte)((b[p] & m) - (b[p - 4] & m)); o[n++] = (byte)((b[p + 1] & m) - (b[p - 3] & m)); o[n++] = (byte)((b[p + 2] & m) - (b[p - 2] & m)); }
                else if (r > 0) { o[n++] = (byte)((b[p] & m) - (b[p - stride] & m)); o[n++] = (byte)((b[p + 1] & m) - (b[p + 1 - stride] & m)); o[n++] = (byte)((b[p + 2] & m) - (b[p + 2 - stride] & m)); }
                else { o[n++] = (byte)(b[p] & m); o[n++] = (byte)(b[p + 1] & m); o[n++] = (byte)(b[p + 2] & m); }
            }
        }
        return n;
    }

    private static byte[] Deflate(byte[] raw, int length, CompressionLevel level)
    {
        var ms = new MemoryStream();
        using (var z = new DeflateStream(ms, level, true)) z.Write(raw, 0, length);
        return ms.ToArray();
    }
}
