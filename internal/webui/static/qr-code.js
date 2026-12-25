// QR codes, for a phone to scan from this screen.

const SVG = 'http://www.w3.org/2000/svg';

/** Draws rows of 0 and 1, always dark on white, because scanners expect that. */
export function qrCode(rows, label) {
  const margin = 4;
  const size = rows.length + 2 * margin;
  const make = (tag, attributes) => {
    const el = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attributes)) el.setAttribute(name, value);
    return el;
  };
  const path = rows.flatMap((row, y) => [...row.matchAll(/1+/g)]
    .map((run) => `M${run.index + margin} ${y + margin}h${run[0].length}v1h-${run[0].length}z`)).join('');
  const svg = make('svg', { viewBox: `0 0 ${size} ${size}`, class: 'qr', role: 'img', 'aria-label': label });
  svg.append(make('rect', { width: size, height: size, fill: '#fff' }), make('path', { d: path, fill: '#000' }));
  return svg;
}
