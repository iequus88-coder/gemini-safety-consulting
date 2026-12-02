import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "안전관제탑 | Safety Consulting",
  description: "회사의 법적 리스크를 통제/지원하는 안전 관제탑",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="ko">
      <head>
        <script src="https://cdn.tailwindcss.com"></script>
      </head>
      <body
        className="bg-slate-950 text-slate-100 antialiased"
        style={{ margin: 0, padding: 0 }}
      >
        {children}
      </body>
    </html>
  );
}
