import type { SVGProps } from "react";

type IconProps = SVGProps<SVGSVGElement> & {
  size?: number;
  strokeWidth?: number;
};

const base = (size = 15, strokeWidth = 1.65): SVGProps<SVGSVGElement> => ({
  width: size,
  height: size,
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth,
  strokeLinecap: "round",
  strokeLinejoin: "round",
  "aria-hidden": true,
});

export function IconSearch({ size = 16, strokeWidth = 1.8, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <circle cx="11" cy="11" r="7.5" />
      <path d="M20.5 20.5l-4.2-4.2" />
    </svg>
  );
}

export function BrandLogo({ size = 16, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" {...props}>
      <path
        d="M12.3 3.5a8.5 8.5 0 1 0 7.9 11.6 6.8 6.8 0 0 1-8.8-8.8 8.3 8.3 0 0 1 .9-2.8z"
        fill="currentColor"
      />
      <path
        d="M17.4 6.2l.85 2.15 2.15.85-2.15.85-.85 2.15-.85-2.15-2.15-.85 2.15-.85.85-2.15z"
        fill="currentColor"
      />
    </svg>
  );
}

export function AntigravityLogo({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" {...props}>
      <path d="M12 3L20 19H16.3L12 10.2L7.7 19H4L12 3Z" fill="currentColor" />
      <circle cx="12" cy="17.6" r="1.9" fill="currentColor" opacity="0.65" />
    </svg>
  );
}

export function IconHome({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <rect x="3.5" y="3.5" width="7" height="7" rx="1.5" />
      <rect x="13.5" y="3.5" width="7" height="7" rx="1.5" />
      <rect x="3.5" y="13.5" width="7" height="7" rx="1.5" />
      <rect x="13.5" y="13.5" width="7" height="7" rx="1.5" />
    </svg>
  );
}

export function IconGlobe({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M3.6 9h16.8M3.6 15h16.8" />
      <path d="M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18" />
    </svg>
  );
}

export function IconShield({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M12 2.8L4.5 6v5.7c0 4.65 3.15 8.85 7.5 10.1 4.35-1.25 7.5-5.45 7.5-10.1V6L12 2.8z" />
      <path d="M9.2 12.2l2 2 3.8-4.2" />
    </svg>
  );
}

export function IconSliders({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M4 6h16M4 12h16M4 18h16" />
      <circle cx="9" cy="6" r="2" fill="var(--bg-side)" />
      <circle cx="15" cy="12" r="2" fill="var(--bg-side)" />
      <circle cx="10" cy="18" r="2" fill="var(--bg-side)" />
    </svg>
  );
}

export function IconTerminal({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <rect x="3" y="4" width="18" height="16" rx="2.2" />
      <path d="M7.5 9.5l3 2.5-3 2.5M12.5 14.5h4" />
    </svg>
  );
}

export function IconPlay({ size = 14, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...props}>
      <path d="M7 4.8c0-1.15 1.24-1.86 2.24-1.28l11.2 6.55c.98.57.98 1.99 0 2.56l-11.2 6.55C8.24 19.76 7 19.05 7 17.9V4.8z" />
    </svg>
  );
}

export function IconSpinner({ size = 14, strokeWidth = 2.1, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M12 3a9 9 0 1 0 9 9" />
    </svg>
  );
}

export function IconCpu({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <rect x="6" y="6" width="12" height="12" rx="2" />
      <rect x="9.5" y="9.5" width="5" height="5" rx="0.8" />
      <path d="M9 2.5V6M15 2.5V6M9 18v3.5M15 18v3.5M2.5 9H6M2.5 15H6M18 9h3.5M18 15h3.5" />
    </svg>
  );
}

export function IconZap({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M13 2.5L4.5 13h6.5l-1 8.5L19.5 11H13V2.5z" />
    </svg>
  );
}

export function IconRadar({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="5" />
      <circle cx="12" cy="12" r="1.2" fill="currentColor" stroke="none" />
      <path d="M12 12l6.2-6.2" />
    </svg>
  );
}

export function IconPlus({ size = 14, strokeWidth = 1.85, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M12 5v14M5 12h14" />
    </svg>
  );
}

export function IconTrash({ size = 13, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M4 7h16M9.5 7V4.8c0-.44.36-.8.8-.8h3.4c.44 0 .8.36.8.8V7" />
      <path d="M6.5 7l.9 12.2c.06.74.68 1.3 1.42 1.3h6.36c.74 0 1.36-.56 1.42-1.3L17.5 7" />
      <path d="M10 11.5v5M14 11.5v5" />
    </svg>
  );
}

export function IconStar({ size = 13, filled = false, ...props }: IconProps & { filled?: boolean }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill={filled ? "currentColor" : "none"}
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d="M12 3.2l2.68 5.43 6 .87-4.34 4.23 1.02 5.97L12 16.88 6.64 19.7l1.02-5.97L3.32 9.5l6-.87L12 3.2z" />
    </svg>
  );
}

export function IconCheck({ size = 13, strokeWidth = 2.1, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M4.5 12.5l5 5 10-10.5" />
    </svg>
  );
}

export function IconCopy({ size = 13, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M6 15H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v1" />
    </svg>
  );
}

export function IconSparkles({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z" />
      <path d="M19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16z" />
    </svg>
  );
}

export function IconPower({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M12 3v8" />
      <path d="M16.95 6.05a7 7 0 1 1-9.9 0" />
    </svg>
  );
}

export function IconLayers({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M12 3l9 4.8-9 4.8-9-4.8L12 3z" />
      <path d="M3 12.6l9 4.8 9-4.8M3 17l9 4.8 9-4.8" />
    </svg>
  );
}

export function IconClean({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M3 17.5l6.5-6.5" />
      <path d="M14.5 3.5l6 6-8.5 8.5a2.8 2.8 0 0 1-4 0L5.5 15.5a2.8 2.8 0 0 1 0-4l9-8z" />
      <path d="M11 7l6 6" />
    </svg>
  );
}

export function IconTray({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <rect x="3" y="4" width="18" height="16" rx="2.2" />
      <path d="M3 14h5.5l1.5 2h4l1.5-2H21" />
    </svg>
  );
}

export function IconGauge({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M4.5 17.5a9 9 0 1 1 15 0" />
      <path d="M12 13l4-4" />
      <circle cx="12" cy="13" r="1.4" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function IconPalette({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <circle cx="12" cy="12" r="9" />
      <circle cx="9.5" cy="9.5" r="1.1" fill="currentColor" stroke="none" />
      <circle cx="14.5" cy="9.5" r="1.1" fill="currentColor" stroke="none" />
      <circle cx="9.5" cy="14.5" r="1.1" fill="currentColor" stroke="none" />
      <circle cx="14.5" cy="14.5" r="1.1" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function IconSnowflake({ size = 16, strokeWidth = 1.65, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M12 2.5v19M3.8 7.25l16.4 9.5M20.2 7.25l-16.4 9.5" />
      <path d="M9.5 5l2.5 2 2.5-2M9.5 19l2.5-2 2.5 2" />
      <path d="M5 10.7l2.5-.7-.6-2.5M19 13.3l-2.5.7.6 2.5" />
      <path d="M19 10.7l-2.5-.7.6-2.5M5 13.3l2.5.7-.6 2.5" />
    </svg>
  );
}

export function IconBell({ size = 14, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.73 21a2 2 0 0 1-3.46 0" />
    </svg>
  );
}

export function IconFolder({ size = 13, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M3 6.5A2 2 0 0 1 5 4.5h4.2l2 2.2H19a2 2 0 0 1 2 2v8.8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6.5z" />
    </svg>
  );
}

export function IconWrench({ size = 13, strokeWidth = 1.7, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M14.7 6.3a4.5 4.5 0 0 0-5.9 5.9l-5.3 5.3a1.5 1.5 0 0 0 2.1 2.1l5.3-5.3a4.5 4.5 0 0 0 5.9-5.9l-2.6 2.6-2.1-2.1 2.6-2.6z" />
    </svg>
  );
}

export function IconArrowRight({ size = 13, strokeWidth = 1.8, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M5 12h14M13 6l6 6-6 6" />
    </svg>
  );
}

export function IconX({ size = 12, strokeWidth = 1.8, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M6 6l12 12M18 6L6 18" />
    </svg>
  );
}

export function IconTelegram({ size = 13, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>
      <path d="M21 4.5L3 11.4l6.2 2.2L18.5 7.5l-6.8 7.6 5.8 4.4L21 4.5z" />
      <path d="M9.2 13.6V19l3-2.9" />
    </svg>
  );
}

export function IconWinMinimize({ size = 11, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" aria-hidden="true" {...props}>
      <path d="M2 6h8" />
    </svg>
  );
}

export function IconWinClose({ size = 11, ...props }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" aria-hidden="true" {...props}>
      <path d="M2.5 2.5l7 7M9.5 2.5l-7 7" />
    </svg>
  );
}

export function IconDownload({ size = 13, strokeWidth = 1.8, ...props }: IconProps) {
  return (
    <svg {...base(size, strokeWidth)} {...props}>
      <path d="M12 4v11" />
      <path d="M7.5 11.5L12 16l4.5-4.5" />
      <path d="M5 19.5h14" />
    </svg>
  );
}
