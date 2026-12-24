export type Box = { x: number; y: number; w: number; h: number };

/** Squarified treemap: areas follow `weight`, tiles stay close to square. Sort heaviest first. */
export function squarify<T extends { weight: number }>(items: T[], box: Box): (T & Box)[] {
	let { x, y, w, h } = box;
	const total = items.reduce((sum, item) => sum + item.weight, 0);
	if (total <= 0 || w <= 0 || h <= 0) return [];
	const scale = (w * h) / total;
	const out: (T & Box)[] = [];
	let rest = items.filter((item) => item.weight > 0);
	while (rest.length > 0) {
		const side = Math.min(w, h);
		let count = 0;
		let sum = 0;
		let best = Infinity;
		for (const item of rest) {
			const next = sum + item.weight * scale;
			// Heaviest first, so the first and the newest tile bound the row's worst ratio.
			const big = rest[0]!.weight * scale;
			const small = item.weight * scale;
			const worst = Math.max((side * side * big) / next ** 2, next ** 2 / (side * side * small));
			if (worst > best) break;
			best = worst;
			sum = next;
			count += 1;
		}
		const depth = sum / side;
		let offset = 0;
		for (const item of rest.slice(0, count)) {
			const length = (item.weight * scale) / depth;
			out.push(
				w >= h
					? { ...item, x, y: y + offset, w: depth, h: length }
					: { ...item, x: x + offset, y, w: length, h: depth },
			);
			offset += length;
		}
		if (w >= h) {
			x += depth;
			w -= depth;
		} else {
			y += depth;
			h -= depth;
		}
		rest = rest.slice(count);
	}
	return out;
}
