/** The two mirrored sets of legs share the same silhouette as the dashboard artwork. */
export function PaukMark() {
  return <svg viewBox="0 0 48 48" width="36" height="36" fill="none" aria-hidden="true">
    <g fill="currentColor">
      {[false, true].map(mirror => <path key={String(mirror)} transform={mirror ? "translate(48) scale(-1 1)" : undefined}
        d="M22 18 13 10 14 2 17 10 24 14ZM21 21 7 15 2 6 4 18 20 25ZM20 24 5 24 0 35 8 28 20 29ZM21 27 10 32 10 44 14 34 24 30Z" />)}
      <path d="M24 7 30 14 29 20 24 23 19 20 18 14ZM24 25 29 22 30 30 24 41 18 30 19 22Z" />
    </g>
    <path d="m22 13 2-2 2 2-2 5Z" fill="var(--spider-inset, #0a1620)" />
  </svg>;
}
