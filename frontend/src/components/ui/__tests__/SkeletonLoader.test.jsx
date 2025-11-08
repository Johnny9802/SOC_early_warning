import { render } from '@testing-library/react';
import SkeletonLoader, { TextSkeleton, ImageSkeleton } from '../SkeletonLoader';

describe('SkeletonLoader', () => {
  test('renders card variant by default', () => {
    const { container } = render(<SkeletonLoader />);
    expect(container.querySelector('.glass')).toBeInTheDocument();
  });

  test('renders table variant', () => {
    const { container } = render(<SkeletonLoader variant="table" rows={3} />);
    const rows = container.querySelectorAll('.space-y-3 > div');
    expect(rows.length).toBe(3);
  });

  test('renders card-grid variant', () => {
    const { container } = render(<SkeletonLoader variant="card-grid" cards={4} />);
    const grid = container.querySelector('.grid');
    expect(grid).toBeInTheDocument();
  });

  test('renders chart variant', () => {
    const { container } = render(<SkeletonLoader variant="chart" />);
    expect(container.querySelector('.h-64')).toBeInTheDocument();
  });

  test('renders stats variant', () => {
    const { container } = render(<SkeletonLoader variant="stats" />);
    const statsGrid = container.querySelector('.grid.grid-cols-1.md\\:grid-cols-2.lg\\:grid-cols-4');
    expect(statsGrid).toBeInTheDocument();
  });

  test('renders modal variant', () => {
    const { container } = render(<SkeletonLoader variant="modal" />);
    const modalContent = container.querySelector('.space-y-6');
    expect(modalContent).toBeInTheDocument();
  });

  test('table variant respects rows prop', () => {
    const { container } = render(<SkeletonLoader variant="table" rows={10} />);
    const rows = container.querySelectorAll('.space-y-3 > div');
    expect(rows.length).toBe(10);
  });

  test('card-grid variant respects cards prop', () => {
    const { container } = render(<SkeletonLoader variant="card-grid" cards={3} />);
    const cards = container.querySelectorAll('.glass');
    expect(cards.length).toBe(3);
  });

  test('all skeleton elements have animate-pulse class', () => {
    const { container } = render(<SkeletonLoader />);
    const pulsingElements = container.querySelectorAll('.animate-pulse');
    expect(pulsingElements.length).toBeGreaterThan(0);
  });
});

describe('TextSkeleton', () => {
  test('renders default 3 lines', () => {
    const { container } = render(<TextSkeleton />);
    const lines = container.querySelectorAll('.space-y-2 > div');
    expect(lines.length).toBe(3);
  });

  test('renders custom number of lines', () => {
    const { container } = render(<TextSkeleton lines={5} />);
    const lines = container.querySelectorAll('.space-y-2 > div');
    expect(lines.length).toBe(5);
  });

  test('last line has different width', () => {
    const { container } = render(<TextSkeleton lines={2} />);
    const lines = container.querySelectorAll('.space-y-2 > div');
    expect(lines[0]).toHaveClass('w-full');
    expect(lines[1]).toHaveClass('w-3/4');
  });
});

describe('ImageSkeleton', () => {
  test('renders with default aspect ratio', () => {
    const { container } = render(<ImageSkeleton />);
    const imageSkeleton = container.querySelector('.aspect-video');
    expect(imageSkeleton).toBeInTheDocument();
  });

  test('renders with custom aspect ratio', () => {
    const { container } = render(<ImageSkeleton aspectRatio="aspect-square" />);
    const imageSkeleton = container.querySelector('.aspect-square');
    expect(imageSkeleton).toBeInTheDocument();
  });

  test('has animate-pulse class', () => {
    const { container } = render(<ImageSkeleton />);
    const pulsingElement = container.querySelector('.animate-pulse');
    expect(pulsingElement).toBeInTheDocument();
  });
});

describe('Stats Skeleton variant', () => {
  test('renders 4 stat cards', () => {
    const { container } = render(<SkeletonLoader variant="stats" />);
    const statCards = container.querySelectorAll('.grid > div');
    expect(statCards.length).toBe(4);
  });
});

describe('Modal Skeleton variant', () => {
  test('renders header section', () => {
    const { container } = render(<SkeletonLoader variant="modal" />);
    const header = container.querySelector('.flex.items-start.justify-between');
    expect(header).toBeInTheDocument();
  });

  test('renders content sections', () => {
    const { container } = render(<SkeletonLoader variant="modal" />);
    const contentSections = container.querySelectorAll('.space-y-4 > div');
    expect(contentSections.length).toBeGreaterThan(0);
  });
});
