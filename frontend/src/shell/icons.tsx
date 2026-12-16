import type { ReactNode } from "react";

/** Drawn on a 20 x 20 grid. Always next to a word, so hidden from screen readers. */
const Icon = ({ children, className = "" }: { children: ReactNode; className?: string }) => (
  <svg
    viewBox="0 0 20 20"
    className={`size-5 shrink-0 ${className}`}
    fill="none"
    stroke="currentColor"
    strokeWidth="1.6"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    {children}
  </svg>
);

/** A phone has no room for icons in the tabs. */
const TAB = "max-sm:hidden";

export const AlertsIcon = () => (
  <Icon className={TAB}>
    <path d="M5 8.5a5 5 0 0 1 10 0c0 4 1.5 5 1.5 5h-13S5 12.5 5 8.5Z" />
    <path d="M8.3 16.5a2 2 0 0 0 3.4 0" />
  </Icon>
);

export const IncidentIcon = () => (
  <Icon className={TAB}>
    <path d="M5 3h7l3.5 3.5V17H5Z" />
    <path d="M8 9.5h4.5M8 13h4.5" />
  </Icon>
);

export const SearchIcon = () => (
  <Icon className={TAB}>
    <circle cx="8.75" cy="8.75" r="5.25" />
    <path d="m12.75 12.75 4 4" />
  </Icon>
);

export const ResultsIcon = () => (
  <Icon className={TAB}>
    <circle cx="10" cy="7.5" r="4.5" />
    <path d="M7.5 11.5 6.5 17l3.5-2 3.5 2-1-5.5" />
  </Icon>
);

export const AssetsIcon = () => (
  <Icon className={TAB}>
    <rect x="3" y="3.5" width="14" height="5.5" rx="1.5" />
    <rect x="3" y="11" width="14" height="5.5" rx="1.5" />
    <path d="M6 6.25h.01M6 13.75h.01" />
  </Icon>
);

export const AdminIcon = () => (
  <Icon className={TAB}>
    <circle cx="7" cy="10" r="3.5" />
    <path d="M10.5 10H17M14.5 10v3" />
  </Icon>
);

export const GameIcon = () => (
  <Icon className={TAB}>
    <path d="M3 6h7M14 6h3M3 14h3M10 14h7" />
    <circle cx="12" cy="6" r="2" />
    <circle cx="8" cy="14" r="2" />
  </Icon>
);

export const CheckIcon = () => (
  <Icon>
    <path d="m4.5 10.5 3.5 3.5 7.5-8" />
  </Icon>
);

export const CrossIcon = () => (
  <Icon>
    <path d="m5.5 5.5 9 9M14.5 5.5l-9 9" />
  </Icon>
);

export const DashIcon = () => (
  <Icon>
    <path d="M5 10h10" />
  </Icon>
);
