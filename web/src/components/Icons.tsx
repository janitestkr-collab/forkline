import type { FC } from 'react';

interface IconProps {
  className?: string;
  size?: number;
  label?: string;
  drawing?: boolean;
}

export const IconForkMark: FC<IconProps> = ({ className = '', size = 18, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 20 20"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <circle className="l-bg" cx="5.5" cy="4.5" r="2.2" />
    <circle className="l-bg" cx="14.5" cy="4.5" r="2.2" />
    <circle className="l-bg" cx="5.5" cy="15.5" r="2.2" />
    <path className="l-art" d="M5.5 6.7V13.3" />
    <path className="l-stroke" pathLength={1} d="M14.5 6.7C14.5 10 5.5 9.2 5.5 12.2" />
    <circle className="l-art" cx="5.5" cy="4.5" r="2" />
    <circle className="l-art" cx="14.5" cy="4.5" r="2" />
    <circle className="l-art" cx="5.5" cy="15.5" r="2" />
  </svg>
);

export const IconPlay: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <polygon className="l-bg" points="4.5,3 12.5,8 4.5,13" />
    <path className="l-art" d="M4.5 3.2L12.3 8L4.5 12.8Z" />
  </svg>
);

export const IconCommand: FC<IconProps> = ({ className = '', size = 13, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <rect className="l-bg" x="6" y="6" width="4" height="4" rx="1" />
    <path
      className="l-art"
      d="M6 6H4.5A1.5 1.5 0 1 1 6 4.5V6ZM10 6H11.5A1.5 1.5 0 1 0 10 4.5V6ZM6 10H4.5A1.5 1.5 0 1 0 6 11.5V10ZM10 10H11.5A1.5 1.5 0 1 1 10 11.5V10ZM6 6H10V10H6Z"
    />
  </svg>
);

export const IconStatusNode: FC<IconProps> = ({ className = '', size = 12, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 12 12"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <circle className="l-bg" cx="6" cy="6" r="5" />
    <circle className="l-led" cx="6" cy="6" r="3" />
  </svg>
);

export const IconShield: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <path className="l-bg" d="M8 2L13 4V8.2C13 11.1 10.9 13.3 8 14.2C5.1 13.3 3 11.1 3 8.2V4L8 2Z" />
    <path className="l-art" d="M8 2L13 4V8.2C13 11.1 10.9 13.3 8 14.2C5.1 13.3 3 11.1 3 8.2V4L8 2Z" />
    <path className="l-stroke" pathLength={1} d="M5.8 8.2L7.3 9.7L10.4 6.5" />
  </svg>
);

export const IconLock: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <rect className="l-bg" x="3.5" y="7.5" width="9" height="6" rx="1.5" />
    <rect className="l-art" x="3.5" y="7.5" width="9" height="6" rx="1.5" />
    <path className="l-stroke" pathLength={1} d="M5.5 7.5V5.5A2.5 2.5 0 0 1 10.5 5.5V7.5" />
  </svg>
);

export const IconGateway: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <rect className="l-bg" x="2.5" y="4" width="11" height="8" rx="2" />
    <path className="l-art" d="M3 6H12.5M10.5 4L12.8 6L10.5 8" />
    <path className="l-stroke" pathLength={1} d="M13 10H3.5M5.5 8L3.2 10L5.5 12" />
  </svg>
);

export const IconBlock: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <circle className="l-bg" cx="8" cy="8" r="5.5" />
    <circle className="l-art" cx="8" cy="8" r="5.5" />
    <path className="l-stroke" pathLength={1} d="M4.5 11.5L11.5 4.5" />
  </svg>
);

export const IconUpload: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <rect className="l-bg" x="3" y="10" width="10" height="3.5" rx="1" />
    <path className="l-art" d="M3 10.5V12.5C3 13 3.4 13.5 4 13.5H12C12.6 13.5 13 13 13 12.5V10.5" />
    <path className="l-stroke" pathLength={1} d="M8 10V3M5.3 5.5L8 2.8L10.7 5.5" />
  </svg>
);

export const IconSliders: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <circle className="l-bg" cx="6" cy="5" r="2" />
    <circle className="l-bg" cx="10.5" cy="11" r="2" />
    <path className="l-art" d="M2.5 5H4.2M7.8 5H13.5M2.5 11H8.7M12.3 11H13.5" />
    <circle className="l-stroke" cx="6" cy="5" r="1.8" />
    <circle className="l-stroke" cx="10.5" cy="11" r="1.8" />
  </svg>
);

export const IconChevron: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <path className="l-bg" d="M6 4.5L10.5 8L6 11.5Z" />
    <path className="l-art" d="M6 4.5L10 8L6 11.5" />
  </svg>
);

export const IconRewind: FC<IconProps> = ({ className = '', size = 13, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <circle className="l-bg" cx="8.5" cy="8.5" r="4.8" />
    <path className="l-art" d="M3.5 6.5A5.2 5.2 0 1 1 4.4 11.8" />
    <path className="l-stroke" pathLength={1} d="M3.2 3.4V6.8H6.6" />
  </svg>
);

export const IconCheck: FC<IconProps> = ({ className = '', size = 14, label, drawing = false }) => (
  <svg
    className={`fl-icon fl-icon--check ${drawing ? 'is-drawing' : ''} ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <circle className="l-bg" cx="8" cy="8" r="5.5" />
    <path className="l-stroke" pathLength={1} d="M4.2 8.2L6.9 10.9L11.8 5.4" />
  </svg>
);

export const IconClose: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <circle className="l-bg" cx="8" cy="8" r="5.5" />
    <path className="l-art" d="M4.8 4.8L11.2 11.2" />
    <path className="l-stroke" pathLength={1} d="M11.2 4.8L4.8 11.2" />
  </svg>
);

export const IconCopy: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <rect className="l-bg" x="5.5" y="5.5" width="7.5" height="8" rx="1.5" />
    <rect className="l-art" x="5.5" y="5.5" width="7.5" height="8" rx="1.5" />
    <path className="l-stroke" pathLength={1} d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4.5A1.5 1.5 0 0 0 3 4V9A1.5 1.5 0 0 0 4.5 10.5H5.5" />
  </svg>
);

export const IconDownload: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <rect className="l-bg" x="3" y="10.5" width="10" height="3" rx="1" />
    <path className="l-art" d="M3 10.5V12.5C3 13 3.4 13.5 4 13.5H12C12.6 13.5 13 13 13 12.5V10.5" />
    <path className="l-stroke" pathLength={1} d="M8 2.8V9.8M5.4 7.3L8 9.9L10.6 7.3" />
  </svg>
);

export const IconSearch: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <circle className="l-bg" cx="7.2" cy="7.2" r="4.3" />
    <circle className="l-art" cx="7.2" cy="7.2" r="4.3" />
    <path className="l-stroke" pathLength={1} d="M10.6 10.6L13.5 13.5" />
  </svg>
);

export const IconFolder: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <path className="l-bg" d="M2.5 4.2C2.5 3.5 3 3 3.7 3H6.5L8 4.8H12.3C13 4.8 13.5 5.3 13.5 6V11.8C13.5 12.5 13 13 12.3 13H3.7C3 13 2.5 12.5 2.5 11.8V4.2Z" />
    <path className="l-art" d="M2.5 4.2C2.5 3.5 3 3 3.7 3H6.5L8 4.8H12.3C13 4.8 13.5 5.3 13.5 6V11.8C13.5 12.5 13 13 12.3 13H3.7C3 13 2.5 12.5 2.5 11.8V4.2Z" />
  </svg>
);

export const IconScan: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <rect className="l-bg" x="3.5" y="3.5" width="9" height="9" rx="1.5" />
    <path
      className="l-art"
      d="M2.5 5.2V3.7C2.5 3 3 2.5 3.7 2.5H5.2M10.8 2.5H12.3C13 2.5 13.5 3 13.5 3.7V5.2M13.5 10.8V12.3C13.5 13 13 13.5 12.3 13.5H10.8M5.2 13.5H3.7C3 13.5 2.5 13 2.5 12.3V10.8"
    />
    <path className="l-stroke" pathLength={1} d="M4.2 8H11.8" />
  </svg>
);

export const IconFile: FC<IconProps> = ({ className = '', size = 14, label }) => (
  <svg
    className={`fl-icon ${className}`.trim()}
    width={size}
    height={size}
    viewBox="0 0 16 16"
    role={label ? 'img' : undefined}
    aria-label={label}
    aria-hidden={label ? undefined : true}
  >
    <path className="l-bg" d="M4 2.5H9.2L12.5 5.8V13.5H4V2.5Z" />
    <path className="l-art" d="M4 2.5H9.2L12.5 5.8V13.5H4V2.5Z" />
    <path className="l-stroke" pathLength={1} d="M9 2.5V6H12.5" />
  </svg>
);
