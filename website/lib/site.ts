import type { Metadata } from "next";

export const SITE = "https://pockethunter.kritarthagrawal.com";
export const REPO = "https://github.com/kritarth1107/pockethunter";
export const AUTHOR_URL = "https://kritarthagrawal.com";
export const AUTHOR = "Kritarth Agrawal";
export const SECURITY_EMAIL = "admin@kritarthagrawal.com";

export function repoFile(path: string): string {
  return `${REPO}/blob/main/${path}`;
}

export function pageMeta(opts: {
  title: string;
  description: string;
  path: string;
  absoluteTitle?: boolean;
}): Metadata {
  const url = opts.path === "/" ? `${SITE}/` : `${SITE}${opts.path}`;
  return {
    title: opts.absoluteTitle ? { absolute: opts.title } : opts.title,
    description: opts.description,
    alternates: { canonical: url },
    openGraph: {
      title: opts.title,
      description: opts.description,
      url,
      siteName: "PocketHunter",
      type: "website",
      locale: "en_US",
      images: [
        {
          url: "/og.png",
          width: 1200,
          height: 630,
          alt: "PocketHunter — cryptocurrency forensics for Windows, Linux and Android",
        },
      ],
    },
    twitter: {
      card: "summary_large_image",
      title: opts.title,
      description: opts.description,
      images: ["/og.png"],
    },
  };
}

export function jsonLdScript(data: unknown): string {
  return JSON.stringify(data).replace(/</g, "\\u003c");
}
