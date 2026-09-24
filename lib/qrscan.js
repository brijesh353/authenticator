// QR decoding helpers around jsQR (loaded as a global by app.html).
// Screenshots are messy inputs, so we retry at a few scales and keep masking
// out codes we already found to support images with several QR codes.

function jsqr() {
  const fn = globalThis.jsQR;
  if (typeof fn !== "function") throw new Error("QR decoder failed to load.");
  return fn;
}

// Chrome cannot createImageBitmap() an SVG blob, so route those through an
// <img> element, which rasterises them for us.
function bitmapFromUrl(url) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.crossOrigin = "anonymous";
    img.onload = () => resolve(createImageBitmap(img));
    img.onerror = () => reject(new Error("Image could not be decoded."));
    img.src = url;
  });
}

export async function loadBitmap(source) {
  if (typeof source === "string") {
    if (/^data:image\/svg\+xml/i.test(source)) return bitmapFromUrl(source);
    try {
      const response = await fetch(source);
      const blob = await response.blob();
      if (blob.type === "image/svg+xml") return bitmapFromUrl(source);
      return await createImageBitmap(blob);
    } catch {
      return bitmapFromUrl(source); // cross-origin URL handed over by the page
    }
  }
  if (source instanceof Blob) return createImageBitmap(source);
  if (source instanceof ImageBitmap) return source;
  throw new Error("Unsupported image source.");
}

function drawToImageData(bitmap, scale, region) {
  const src = region || { x: 0, y: 0, width: bitmap.width, height: bitmap.height };
  const width = Math.max(1, Math.round(src.width * scale));
  const height = Math.max(1, Math.round(src.height * scale));
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.imageSmoothingEnabled = scale < 1;
  ctx.drawImage(bitmap, src.x, src.y, src.width, src.height, 0, 0, width, height);
  return ctx.getImageData(0, 0, width, height);
}

function maskLocation(imageData, location) {
  const xs = [location.topLeftCorner.x, location.topRightCorner.x, location.bottomLeftCorner.x, location.bottomRightCorner.x];
  const ys = [location.topLeftCorner.y, location.topRightCorner.y, location.bottomLeftCorner.y, location.bottomRightCorner.y];
  const pad = 4;
  const x0 = Math.max(0, Math.floor(Math.min(...xs)) - pad);
  const x1 = Math.min(imageData.width, Math.ceil(Math.max(...xs)) + pad);
  const y0 = Math.max(0, Math.floor(Math.min(...ys)) - pad);
  const y1 = Math.min(imageData.height, Math.ceil(Math.max(...ys)) + pad);
  if (x1 <= x0 || y1 <= y0) return false;
  const data = imageData.data;
  for (let y = y0; y < y1; y++) {
    let offset = (y * imageData.width + x0) * 4;
    for (let x = x0; x < x1; x++) {
      data[offset] = 255;
      data[offset + 1] = 255;
      data[offset + 2] = 255;
      data[offset + 3] = 255;
      offset += 4;
    }
  }
  return true;
}

function scalesFor(width, height) {
  const maxDim = Math.max(width, height);
  if (maxDim <= 400) return [1, 2, 4];
  if (maxDim <= 1200) return [1, 2];
  return [1, 0.6, 1.6];
}

function scanImageData(imageData, maxCodes) {
  const decode = jsqr();
  const found = [];
  for (let i = 0; i < maxCodes; i++) {
    const result = decode(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: "attemptBoth",
    });
    if (!result || !result.data) break;
    found.push(result.data);
    if (!result.location || !maskLocation(imageData, result.location)) break;
  }
  return found;
}

function scanRegion(bitmap, region, maxCodes) {
  const found = [];
  for (const scale of scalesFor(region.width, region.height)) {
    // Keep the working image under ~12MP so a 4K screenshot stays responsive.
    if (region.width * scale * region.height * scale > 12e6) continue;
    for (const text of scanImageData(drawToImageData(bitmap, scale, region), maxCodes)) {
      if (!found.includes(text)) found.push(text);
    }
    if (found.length) break;
  }
  return found;
}

// Window start positions: evenly spaced by `step`, with a final flush-right
// window so the edge of the image is never left half-covered.
function positions(start, total, size, step) {
  if (size >= total) return [start];
  const out = [];
  for (let p = start; p < start + total - size; p += step) out.push(Math.round(p));
  out.push(start + total - size);
  return [...new Set(out)];
}

// Square windows sliding across the image at a few sizes, each overlapping its
// neighbour by half. A window has to be big enough to hold one whole QR code
// but small enough to exclude the next one, and we do not know the code size
// up front - hence several passes, largest first.
function windowRegions(base) {
  const regions = [];
  const shortEdge = Math.min(base.width, base.height);
  for (const factor of [1, 0.66, 0.45]) {
    const size = Math.round(shortEdge * factor);
    if (size < 120) continue;
    const step = Math.max(60, Math.round(size / 2));
    for (const y of positions(base.y, base.height, size, step)) {
      for (const x of positions(base.x, base.width, size, step)) {
        regions.push({
          x,
          y,
          width: Math.min(size, base.x + base.width - x),
          height: Math.min(size, base.y + base.height - y),
        });
      }
    }
    if (size >= shortEdge && base.width === base.height) break; // one window already covers it
  }
  return regions;
}

/**
 * Scan a bitmap (optionally only a region of it) and return the decoded strings.
 * @param {ImageBitmap} bitmap
 * @param {{region?: {x:number,y:number,width:number,height:number}, maxCodes?: number}} options
 */
export function scanBitmap(bitmap, { region = null, maxCodes = 8 } = {}) {
  const base = region || { x: 0, y: 0, width: bitmap.width, height: bitmap.height };
  const results = [];
  const add = (texts) => {
    for (const text of texts) if (!results.includes(text)) results.push(text);
  };

  add(scanRegion(bitmap, base, maxCodes));
  if (results.length) return results;

  // jsQR finds nothing at all when one image holds several QR codes - their
  // finder patterns get mixed into a single bogus candidate. Sweeping a window
  // over the image isolates them one at a time.
  for (const window of windowRegions(base)) {
    const scale = Math.min(1, Math.sqrt(4e6 / (window.width * window.height)));
    add(scanImageData(drawToImageData(bitmap, scale, window), 2));
    if (results.length >= maxCodes) break;
  }
  return results;
}
