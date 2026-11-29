/** @type {import('next').NextConfig} */
const isDev = process.env.NODE_ENV !== "production";

const nextConfig = {
  reactStrictMode: true,
  // Static export: `echoint console` serves `out/` (copied into the Python package) next to
  // the live case data (/data/cases.json, /data/case/<id>.json).
  ...(isDev ? {} : { output: "export" }),
  trailingSlash: true,
  images: { unoptimized: true },
  // `npm run dev`: proxy the data endpoints to a running `echoint console --no-open`.
  ...(isDev
    ? {
        async rewrites() {
          const api = process.env.ECHOINT_API || "http://127.0.0.1:8765";
          return [{ source: "/data/:path*", destination: `${api}/data/:path*` }];
        },
      }
    : {}),
};

export default nextConfig;
