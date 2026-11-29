import Link from "next/link";

export default function NotFound() {
  return (
    <div className="mt-24 text-center">
      <div className="font-mono text-sm text-faint">404</div>
      <h1 className="mt-2 text-3xl font-bold text-fg-strong">This view does not exist</h1>
      <Link href="/" className="mt-6 inline-flex h-10 items-center rounded-full bg-brand px-5 text-brand-fg">Back to the overview</Link>
    </div>
  );
}
