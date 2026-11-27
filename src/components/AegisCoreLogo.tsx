import React, { useState } from 'react';
import { VISUAL_ASSETS } from '../data/knowledgeAndEnterpriseData';

interface AegisCoreLogoProps {
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

const SIZE_CLASSES: Record<'sm' | 'md' | 'lg', string> = {
  sm: 'w-7 h-7 rounded-md',
  md: 'w-9 h-9 rounded-lg',
  lg: 'w-12 h-12 rounded-xl',
};

export const AegisCoreLogo: React.FC<AegisCoreLogoProps> = ({
  size = 'sm',
  className = '',
}) => {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <span
      className={`inline-flex items-center justify-center overflow-hidden border border-cyan-500/40 bg-slate-950 shrink-0 ${SIZE_CLASSES[size]} ${className}`}
    >
      {!imgFailed ? (
        <img
          src={VISUAL_ASSETS.brandLogo}
          alt="AegisCore hexagonal lattice shield logo"
          referrerPolicy="no-referrer"
          className="w-full h-full object-cover scale-110"
          onError={() => setImgFailed(true)}
        />
      ) : (
        <svg
          viewBox="0 0 32 32"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          className="w-4/5 h-4/5"
          aria-hidden="true"
        >
          <path
            d="M16 2.5L27.5 9V23L16 29.5L4.5 23V9L16 2.5Z"
            stroke="#22d3ee"
            strokeWidth="2"
          />
          <path
            d="M16 7.5L23 11.5V20.5L16 24.5L9 20.5V11.5L16 7.5Z"
            stroke="#cbd5e1"
            strokeWidth="1.5"
          />
          <path
            d="M16 12L19.5 16L16 20L12.5 16L16 12Z"
            fill="#22d3ee"
          />
        </svg>
      )}
    </span>
  );
};
