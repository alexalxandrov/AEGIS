import { Link } from "react-router-dom";

export function PlaceholderPage({ title }: { title: string }) {
  return (
    <div className="space-y-4 max-w-3xl">
      <h1 className="text-2xl font-semibold">{title}</h1>
      <section className="panel p-6 space-y-2">
        <p className="text-sm font-medium">This workspace is not wired to the backend yet.</p>
        <p className="text-sm text-[var(--text-muted)]">
          The navigation route is present, but this feature is not presented as operational until
          its API, data model, and operator workflow are implemented and tested.
        </p>
        <Link className="text-sm text-accent hover:underline" to="../overview">
          Return to overview
        </Link>
      </section>
    </div>
  );
}
