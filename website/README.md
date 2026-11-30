# PocketHunter site

Static product site for [PocketHunter](https://github.com/kritarth1107/pockethunter). Next.js App Router, `output: 'export'`, deployed as Cloudflare Workers static assets.

```sh
npm install
npm run build      # writes ./out
npm run preview    # next build && wrangler dev
npm run deploy     # next build && wrangler deploy
```

Worker name: `pockethunter-site` (`wrangler.jsonc`). No custom domain is configured here.

The 5×7 screen face used by the OLED illustration is the Adafruit-GFX classic font (Copyright © 2012 Adafruit Industries, BSD), the same glyphs vendored in `firmware/main/ph_font.c`. See `firmware/third_party_licenses/Adafruit-GFX-LICENSE.txt`.

Page copy is limited to what the PocketHunter repository documents. The firmware README states that the firmware has not been run on the board yet.
