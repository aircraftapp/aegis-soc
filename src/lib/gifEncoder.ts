/**
 * Zero-dependency browser-native GIF89a binary encoder (256-color fixed SOC palette + LZW).
 * Generates genuine animated .gif Blobs & Object URLs from HTML5 Canvas frames for
 * interactive HSM-7 architecture and cryptographic key-rotation visualizations.
 */

export interface GifPaletteEntry {
  r: number;
  g: number;
  b: number;
}

/**
 * Builds a deterministic 256-color palette optimized for dark SOC/telemetry diagrams
 * (rich slate ramp + cyan, emerald, amber, rose, purple, and white highlights).
 */
function buildSocPalette(): Uint8Array {
  const palette = new Uint8Array(256 * 3);
  let idx = 0;

  const setColor = (r: number, g: number, b: number) => {
    if (idx >= 256) return;
    palette[idx * 3] = Math.max(0, Math.min(255, Math.round(r)));
    palette[idx * 3 + 1] = Math.max(0, Math.min(255, Math.round(g)));
    palette[idx * 3 + 2] = Math.max(0, Math.min(255, Math.round(b)));
    idx += 1;
  };

  // 6x6x6 RGB web cube = 216 entries (fast nearest-color math)
  for (let r = 0; r < 6; r++) {
    for (let g = 0; g < 6; g++) {
      for (let b = 0; b < 6; b++) {
        setColor(r * 51, g * 51, b * 51);
      }
    }
  }

  // 40 tailored SOC / ArchiMate accent & slate tones for ultra-crisp rendering
  const socTones: Array<[number, number, number]> = [
    [2, 6, 23], // slate-950
    [15, 23, 42], // slate-900
    [30, 41, 59], // slate-800
    [51, 65, 85], // slate-700
    [71, 85, 105], // slate-600
    [100, 116, 139], // slate-500
    [148, 163, 184], // slate-400
    [203, 213, 225], // slate-300
    [226, 232, 240], // slate-200
    [241, 245, 249], // slate-100
    [255, 255, 255], // white
    [8, 51, 68], // cyan-950
    [14, 116, 144], // cyan-700
    [6, 182, 212], // cyan-500
    [34, 211, 238], // cyan-400
    [103, 232, 249], // cyan-300
    [165, 243, 252], // cyan-200
    [6, 78, 59], // emerald-900
    [4, 120, 87], // emerald-700
    [16, 185, 129], // emerald-500
    [52, 211, 153], // emerald-400
    [110, 231, 183], // emerald-300
    [167, 243, 208], // emerald-200
    [120, 53, 15], // amber-900
    [180, 83, 9], // amber-700
    [245, 158, 11], // amber-500
    [251, 191, 36], // amber-400
    [253, 230, 138], // amber-200
    [136, 19, 55], // rose-900
    [190, 18, 60], // rose-700
    [244, 63, 94], // rose-500
    [251, 113, 133], // rose-400
    [76, 29, 149], // purple-900
    [124, 58, 237], // purple-600
    [167, 139, 250], // purple-400
    [196, 181, 253], // purple-300
    [2, 132, 199], // sky-600
    [56, 189, 248], // sky-400
    [186, 230, 253], // sky-200
    [238, 242, 246], // soc-light paper
  ];

  for (const [r, g, b] of socTones) {
    setColor(r, g, b);
  }

  return palette;
}

const SOC_PALETTE = buildSocPalette();

function mapRgbaToIndexed(
  rgba: Uint8ClampedArray,
  pixelCount: number,
  palette: Uint8Array
): Uint8Array {
  const indexed = new Uint8Array(pixelCount);
  const cache = new Map<number, number>();

  for (let i = 0; i < pixelCount; i++) {
    const o = i * 4;
    const r = rgba[o];
    const g = rgba[o + 1];
    const b = rgba[o + 2];
    const key = ((r >> 2) << 12) | ((g >> 2) << 6) | (b >> 2);
    const cached = cache.get(key);
    if (cached !== undefined) {
      indexed[i] = cached;
      continue;
    }

    // Start with fast 6x6x6 cube guess
    const cr = Math.round(r / 51);
    const cg = Math.round(g / 51);
    const cb = Math.round(b / 51);
    let bestIdx = cr * 36 + cg * 6 + cb;
    let dr = r - palette[bestIdx * 3];
    let dg = g - palette[bestIdx * 3 + 1];
    let db = b - palette[bestIdx * 3 + 2];
    let bestDist = dr * dr + dg * dg + db * db;

    // Also test the 40 tailored SOC accent entries (indices 216..255)
    for (let p = 216; p < 256; p++) {
      dr = r - palette[p * 3];
      dg = g - palette[p * 3 + 1];
      db = b - palette[p * 3 + 2];
      const dist = dr * dr + dg * dg + db * db;
      if (dist < bestDist) {
        bestDist = dist;
        bestIdx = p;
      }
    }

    cache.set(key, bestIdx);
    indexed[i] = bestIdx;
  }

  return indexed;
}

/**
 * Standard GIF LZW encoder (variable bit-width 9..12 bits, clear code = 256, EOI = 257).
 */
function lzwEncode(indices: Uint8Array, minCodeSize: number): Uint8Array {
  const clearCode = 1 << minCodeSize;
  const eoiCode = clearCode + 1;

  const outBytes: number[] = [];
  let bitBuffer = 0;
  let bitCount = 0;

  const writeBits = (code: number, width: number) => {
    bitBuffer |= code << bitCount;
    bitCount += width;
    while (bitCount >= 8) {
      outBytes.push(bitBuffer & 0xff);
      bitBuffer >>= 8;
      bitCount -= 8;
    }
  };

  let codeSize = minCodeSize + 1;
  let nextCode = eoiCode + 1;
  // Use Int32Array hash table for blazing fast encoding without GC churn
  const tableSize = 5003;
  const keys = new Int32Array(tableSize);
  const vals = new Int32Array(tableSize);

  const resetTable = () => {
    keys.fill(-1);
    codeSize = minCodeSize + 1;
    nextCode = eoiCode + 1;
  };

  resetTable();
  writeBits(clearCode, codeSize);

  if (indices.length > 0) {
    let prefix = indices[0];
    for (let i = 1; i < indices.length; i++) {
      const k = indices[i];
      const combined = (prefix << 8) | k;
      let slot = ((combined * 2654435761) >>> 0) % tableSize;
      let found = -1;

      while (keys[slot] !== -1) {
        if (keys[slot] === combined) {
          found = vals[slot];
          break;
        }
        slot = (slot + 1) % tableSize;
      }

      if (found !== -1) {
        prefix = found;
      } else {
        writeBits(prefix, codeSize);
        if (nextCode < 4096) {
          keys[slot] = combined;
          vals[slot] = nextCode;
          nextCode += 1;
          if (nextCode > 1 << codeSize && codeSize < 12) {
            codeSize += 1;
          }
        } else {
          writeBits(clearCode, codeSize);
          resetTable();
        }
        prefix = k;
      }
    }
    writeBits(prefix, codeSize);
  }

  writeBits(eoiCode, codeSize);
  if (bitCount > 0) {
    outBytes.push(bitBuffer & 0xff);
  }

  // Pack into GIF sub-blocks (max 255 bytes per block) + block terminator 0x00
  const subBlocks: number[] = [];
  let offset = 0;
  while (offset < outBytes.length) {
    const chunkLen = Math.min(255, outBytes.length - offset);
    subBlocks.push(chunkLen);
    for (let i = 0; i < chunkLen; i++) {
      subBlocks.push(outBytes[offset + i]);
    }
    offset += chunkLen;
  }
  subBlocks.push(0x00);

  return new Uint8Array(subBlocks);
}

/**
 * Encodes an array of ImageData frames into a looping GIF89a Blob.
 * @param frames Array of Canvas ImageData frames (all identical width x height)
 * @param delayCs Frame delay in centiseconds (e.g., 10 = 100ms / 10fps)
 */
export function encodeAnimatedGif(frames: ImageData[], delayCs = 10): Blob {
  if (frames.length === 0) {
    throw new Error('Cannot encode GIF with zero frames');
  }

  const width = frames[0].width;
  const height = frames[0].height;
  const chunks: Uint8Array[] = [];

  const pushBytes = (...bytes: number[]) => {
    chunks.push(new Uint8Array(bytes));
  };

  // 1. GIF89a Header
  pushBytes(0x47, 0x49, 0x46, 0x38, 0x39, 0x61);

  // 2. Logical Screen Descriptor (Global Color Table Flag=1, Color Res=7, Sort=0, Size=7 => 256 colors)
  pushBytes(
    width & 0xff,
    (width >> 8) & 0xff,
    height & 0xff,
    (height >> 8) & 0xff,
    0xf7,
    0x00,
    0x00
  );

  // 3. Global Color Table (256 * 3 = 768 bytes)
  chunks.push(SOC_PALETTE);

  // 4. Netscape 2.0 Application Extension (Infinite Loop: 0x0000)
  pushBytes(
    0x21,
    0xff,
    0x0b,
    0x4e,
    0x45,
    0x54,
    0x53,
    0x43,
    0x41,
    0x50,
    0x45,
    0x32,
    0x2e,
    0x30,
    0x03,
    0x01,
    0x00,
    0x00,
    0x00
  );

  // 5. Frame Blocks
  const pixelCount = width * height;
  for (const frame of frames) {
    // Graphic Control Extension (Disposal = none, User Input = 0, Transparent = 0)
    pushBytes(
      0x21,
      0xf9,
      0x04,
      0x04,
      delayCs & 0xff,
      (delayCs >> 8) & 0xff,
      0x00,
      0x00
    );

    // Image Descriptor
    pushBytes(
      0x2c,
      0x00,
      0x00,
      0x00,
      0x00,
      width & 0xff,
      (width >> 8) & 0xff,
      height & 0xff,
      (height >> 8) & 0xff,
      0x00
    );

    // LZW Minimum Code Size = 8
    pushBytes(0x08);
    const indexed = mapRgbaToIndexed(frame.data, pixelCount, SOC_PALETTE);
    chunks.push(lzwEncode(indexed, 8));
  }

  // 6. GIF Trailer
  pushBytes(0x3b);

  const blobParts: BlobPart[] = chunks.map((chunk) => {
    const copy = new Uint8Array(chunk.byteLength);
    copy.set(chunk);
    return copy.buffer;
  });

  return new Blob(blobParts, { type: 'image/gif' });
}
