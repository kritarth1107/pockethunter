import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import { IBM_Plex_Mono, Source_Sans_3, Syne } from "next/font/google";
import { Footer } from "@/components/Footer";
import { Header } from "@/components/Header";
import { AUTHOR, AUTHOR_URL, SITE } from "@/lib/site";
import "./globals.css";

const display = Syne({ subsets: ["latin"], variable: "--font-display", display: "swap" });
const sans = Source_Sans_3({ subsets: ["latin"], variable: "--font-sans", display: "swap" });
const mono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  metadataBase: new URL(SITE),
  title: {
    default: "PocketHunter",
    template: "%s · PocketHunter",
  },
  description:
    "PocketHunter is cryptocurrency forensics for Windows, Linux and Android: a USB collector device, a collector that installs nothing, and an analyzer that seals evidence with the device.",
  applicationName: "PocketHunter",
  authors: [{ name: AUTHOR, url: AUTHOR_URL }],
  creator: AUTHOR,
  keywords: [
    "PocketHunter",
    "cryptocurrency forensics",
    "ESP32-P4",
    "digital forensics",
    "evidence collection",
  ],
  icons: { icon: "/brand/icon.png", apple: "/brand/icon.png" },
  robots: { index: true, follow: true },
};

export const viewport: Viewport = {
  themeColor: "#0b0b0e",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${display.variable} ${sans.variable} ${mono.variable}`}>
      <body>
        <a className="skip" href="#content">
          Skip to content
        </a>
        <Header />
        <main id="content">{children}</main>
        <Footer />
      </body>
    </html>
  );
}
