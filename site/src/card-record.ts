/**
 * What each share card was photographed from. stills.ts writes it next to the pictures (media/share/cards.json, kept
 * out of the site); check.ts recomputes it from cards.ts and stops the build when a picture is older than its design.
 */
import { join, resolve } from "node:path";
import { CSS, markup, SIZES, type Card } from "./cards";

export const recordFile = join(resolve(import.meta.dir, ".."), "media/share/cards.json");

/**
 * A card's design: its markup at both sizes (the copy, and the art drawn from facts and the classifier) and the cards'
 * own stylesheet. The site's site.css and home.css, which the card page also loads, are not part of it.
 */
export const cardDigest = (k: Card) => new Bun.CryptoHasher("sha256").update(CSS).update(markup(k, SIZES.og)).update(markup(k, SIZES.x)).digest("hex").slice(0, 16);
