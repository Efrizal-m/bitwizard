// Reading pictures, and making them smaller than a phone takes them.
import { h } from './dom.js';

const LONG_SIDE = 2400; // dots, which makes about 200 to the inch for a whole letter
const WORTH_IT = 1_500_000; // bytes, from where on the size matters
const TOO_MUCH = 50_000_000; // for the memory of a phone, and no photo is that large

/** Reads a picture, the right way up. Fails if the browser does not know its format. */
export async function decode(blob) {
  try {
    return await createImageBitmap(blob, { imageOrientation: 'from-image' });
  } catch (err) {
    if (!(err instanceof TypeError)) throw err;
    return createImageBitmap(blob); // this browser has no such option, and turns pictures anyway
  }
}

/** Draws a picture with no side longer than limit, and lets go of the original. */
export function draw(bitmap, limit) {
  const scale = Math.min(1, limit / Math.max(bitmap.width, bitmap.height));
  const canvas = h('canvas', { width: Math.round(bitmap.width * scale), height: Math.round(bitmap.height * scale) });
  const pen = canvas.getContext('2d');
  pen.fillStyle = 'white'; // behind what is transparent
  pen.fillRect(0, 0, canvas.width, canvas.height);
  pen.imageSmoothingQuality = 'high';
  pen.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  bitmap.close();
  return canvas;
}

/**
 * Whether a page gets back what it has drawn. Browsers that guard against being recognised
 * may hand out noise instead, and a photo made from that would be lost.
 */
function faithful() {
  const canvas = h('canvas', { width: 8, height: 8 });
  const pen = canvas.getContext('2d');
  pen.fillStyle = 'rgb(51, 102, 153)';
  pen.fillRect(0, 0, 8, 8);
  return pen.getImageData(0, 0, 8, 8).data.every((value, i) => Math.abs(value - [51, 102, 153, 255][i % 4]) < 12);
}

/** Makes a smaller file of a large photo. Resolves to null if that is not worth it. */
export async function shrink(file) {
  if (file.size < WORTH_IT || file.size > TOO_MUCH || !/^image\/(?!gif|svg)/.test(file.type) || !faithful()) return null;
  try {
    const canvas = draw(await decode(file), LONG_SIDE);
    const blob = await new Promise((resolve) => { canvas.toBlob(resolve, 'image/jpeg', 0.8); });
    if (!blob || blob.size > 0.7 * file.size) return null;
    return new File([blob], `${file.name.replace(/\.[^.]*$/, '')}.jpg`, { type: blob.type });
  } catch {
    return null; // no picture, or none that this browser knows
  }
}
