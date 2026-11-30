import type { MetadataRoute } from "next";
import { SITE } from "@/lib/site";

export const dynamic = "force-static";

const PATHS = [
  "/",
  "/how-it-works/",
  "/hardware/",
  "/hardware/board/",
  "/hardware/storage/",
  "/hardware/display/",
  "/hardware/usb/",
  "/hardware/wiring/",
  "/build/",
  "/software/",
  "/getting-started/",
  "/faq/",
];

export default function sitemap(): MetadataRoute.Sitemap {
  return PATHS.map((path) => ({
    url: path === "/" ? `${SITE}/` : `${SITE}${path}`,
    lastModified: "2026-11-30",
    changeFrequency: "monthly",
    priority: path === "/" ? 1 : 0.7,
  }));
}
