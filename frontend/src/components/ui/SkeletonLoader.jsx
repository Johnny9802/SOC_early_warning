'use client';

import PropTypes from 'prop-types';

export default function SkeletonLoader({ variant = 'card', rows = 5, cards = 6 }) {
  if (variant === 'table') {
    return <TableSkeleton rows={rows} />;
  }

  if (variant === 'card-grid') {
    return <CardGridSkeleton cards={cards} />;
  }

  if (variant === 'chart') {
    return <ChartSkeleton />;
  }

  if (variant === 'stats') {
    return <StatsSkeleton />;
  }

  if (variant === 'modal') {
    return <ModalSkeleton />;
  }

  return <CardSkeleton />;
}

SkeletonLoader.propTypes = {
  variant: PropTypes.oneOf(['card', 'table', 'card-grid', 'chart', 'stats', 'modal']),
  rows: PropTypes.number,
  cards: PropTypes.number
};

// Base skeleton element
function SkeletonElement({ className = '', width = 'w-full', height = 'h-4' }) {
  return (
    <div
      className={`${width} ${height} bg-cyber-border rounded animate-pulse ${className}`}
      aria-hidden="true"
    />
  );
}

// Card skeleton
function CardSkeleton() {
  return (
    <div className="glass p-6 rounded-lg border border-cyber-border">
      <div className="flex items-start gap-4">
        <SkeletonElement width="w-12" height="h-12" className="rounded-full" />
        <div className="flex-1 space-y-3">
          <SkeletonElement width="w-3/4" height="h-6" />
          <SkeletonElement width="w-full" height="h-4" />
          <SkeletonElement width="w-5/6" height="h-4" />
        </div>
      </div>
    </div>
  );
}

// Table skeleton
function TableSkeleton({ rows }) {
  return (
    <div className="glass p-6 rounded-lg border border-cyber-border">
      {/* Header */}
      <div className="flex gap-4 mb-4 pb-3 border-b border-cyber-border">
        <SkeletonElement width="w-1/4" height="h-4" />
        <SkeletonElement width="w-1/4" height="h-4" />
        <SkeletonElement width="w-1/4" height="h-4" />
        <SkeletonElement width="w-1/4" height="h-4" />
      </div>

      {/* Rows */}
      <div className="space-y-3">
        {Array.from({ length: rows }).map((_, idx) => (
          <div key={idx} className="flex gap-4 py-2">
            <SkeletonElement width="w-1/4" height="h-5" />
            <SkeletonElement width="w-1/4" height="h-5" />
            <SkeletonElement width="w-1/4" height="h-5" />
            <SkeletonElement width="w-1/4" height="h-5" />
          </div>
        ))}
      </div>
    </div>
  );
}

// Card grid skeleton
function CardGridSkeleton({ cards }) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
      {Array.from({ length: cards }).map((_, idx) => (
        <CardSkeleton key={idx} />
      ))}
    </div>
  );
}

// Chart skeleton
function ChartSkeleton() {
  return (
    <div className="glass p-6 rounded-lg border border-cyber-border">
      <div className="space-y-4">
        <SkeletonElement width="w-1/3" height="h-6" />
        <div className="h-64 flex items-end justify-between gap-2">
          {Array.from({ length: 8 }).map((_, idx) => (
            <SkeletonElement
              key={idx}
              width="w-full"
              height={`h-${Math.floor(Math.random() * 48) + 16}`}
            />
          ))}
        </div>
        <div className="flex justify-center gap-4">
          <SkeletonElement width="w-20" height="h-3" />
          <SkeletonElement width="w-20" height="h-3" />
          <SkeletonElement width="w-20" height="h-3" />
        </div>
      </div>
    </div>
  );
}

// Stats cards skeleton
function StatsSkeleton() {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
      {Array.from({ length: 4 }).map((_, idx) => (
        <div key={idx} className="glass p-6 rounded-lg border border-cyber-border">
          <div className="flex items-center justify-between">
            <div className="space-y-2 flex-1">
              <SkeletonElement width="w-1/2" height="h-4" />
              <SkeletonElement width="w-3/4" height="h-8" />
            </div>
            <SkeletonElement width="w-10" height="h-10" className="rounded-full" />
          </div>
        </div>
      ))}
    </div>
  );
}

// Modal skeleton
function ModalSkeleton() {
  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div className="space-y-2 flex-1">
          <SkeletonElement width="w-1/2" height="h-6" />
          <SkeletonElement width="w-1/3" height="h-4" />
        </div>
        <SkeletonElement width="w-8" height="h-8" />
      </div>

      {/* Content sections */}
      <div className="space-y-4">
        <SkeletonElement width="w-full" height="h-24" />
        <div className="grid grid-cols-2 gap-4">
          <SkeletonElement width="w-full" height="h-16" />
          <SkeletonElement width="w-full" height="h-16" />
        </div>
        <SkeletonElement width="w-full" height="h-32" />
      </div>
    </div>
  );
}

SkeletonElement.propTypes = {
  className: PropTypes.string,
  width: PropTypes.string,
  height: PropTypes.string
};

TableSkeleton.propTypes = {
  rows: PropTypes.number.isRequired
};

CardGridSkeleton.propTypes = {
  cards: PropTypes.number.isRequired
};

// Text lines skeleton
export function TextSkeleton({ lines = 3 }) {
  return (
    <div className="space-y-2">
      {Array.from({ length: lines }).map((_, idx) => (
        <SkeletonElement
          key={idx}
          width={idx === lines - 1 ? 'w-3/4' : 'w-full'}
          height="h-4"
        />
      ))}
    </div>
  );
}

TextSkeleton.propTypes = {
  lines: PropTypes.number
};

// Image skeleton
export function ImageSkeleton({ aspectRatio = 'aspect-video' }) {
  return (
    <div className={`w-full ${aspectRatio} bg-cyber-border rounded animate-pulse`} />
  );
}

ImageSkeleton.propTypes = {
  aspectRatio: PropTypes.string
};
