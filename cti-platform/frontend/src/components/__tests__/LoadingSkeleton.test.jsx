import { render, screen } from '@testing-library/react';
import LoadingSkeleton, { TableSkeleton, ChartSkeleton, CardSkeleton, MapSkeleton } from '../LoadingSkeleton';

describe('LoadingSkeleton', () => {
  describe('default variant', () => {
    test('renders loading spinner with default type', () => {
      const { container } = render(<LoadingSkeleton />);
      expect(screen.getByText('Loading Module...')).toBeInTheDocument();
      expect(screen.getByText('Initializing threat intelligence data')).toBeInTheDocument();
      const spinner = container.querySelector('.animate-spin');
      expect(spinner).toBeInTheDocument();
    });

    test('renders with correct structure', () => {
      render(<LoadingSkeleton type="default" />);
      expect(screen.getByText('Loading Module...')).toBeInTheDocument();
    });
  });

  describe('minimal variant', () => {
    test('renders minimal spinner only', () => {
      const { container } = render(<LoadingSkeleton type="minimal" />);
      const spinner = container.querySelector('.animate-spin');
      expect(spinner).toBeInTheDocument();
      expect(screen.queryByText('Loading Module...')).not.toBeInTheDocument();
    });
  });

  describe('dashboard variant', () => {
    test('renders dashboard skeleton with all sections', () => {
      const { container } = render(<LoadingSkeleton type="dashboard" />);

      // Should have stat cards (4 of them)
      const statCards = container.querySelectorAll('.grid.grid-cols-1.md\\:grid-cols-2.lg\\:grid-cols-4 > div');
      expect(statCards.length).toBe(4);

      // Should have chart section
      const chartSection = container.querySelector('.h-64');
      expect(chartSection).toBeInTheDocument();

      // Should have table rows (5 of them)
      const tableRows = container.querySelectorAll('.space-y-3 > div');
      expect(tableRows.length).toBeGreaterThan(0);
    });

    test('has animate-pulse class', () => {
      const { container } = render(<LoadingSkeleton type="dashboard" />);
      const animatedDiv = container.querySelector('.animate-pulse');
      expect(animatedDiv).toBeInTheDocument();
    });
  });
});

describe('TableSkeleton', () => {
  test('renders correct number of rows', () => {
    const { container } = render(<TableSkeleton rows={3} />);
    const rows = container.querySelectorAll('.space-y-3 > div');
    expect(rows.length).toBe(3);
  });

  test('renders default 5 rows when no prop provided', () => {
    const { container } = render(<TableSkeleton />);
    const rows = container.querySelectorAll('.space-y-3 > div');
    expect(rows.length).toBe(5);
  });

  test('has animate-pulse class', () => {
    const { container } = render(<TableSkeleton />);
    const animatedDiv = container.querySelector('.animate-pulse');
    expect(animatedDiv).toBeInTheDocument();
  });
});

describe('ChartSkeleton', () => {
  test('renders chart skeleton structure', () => {
    const { container } = render(<ChartSkeleton />);
    expect(container.querySelector('.bg-cyber-card')).toBeInTheDocument();
  });

  test('renders 6 chart bars', () => {
    const { container } = render(<ChartSkeleton />);
    const bars = container.querySelectorAll('.space-y-4 > div');
    expect(bars.length).toBe(6);
  });

  test('has animate-pulse class', () => {
    const { container } = render(<ChartSkeleton />);
    const animatedDiv = container.querySelector('.animate-pulse');
    expect(animatedDiv).toBeInTheDocument();
  });
});

describe('CardSkeleton', () => {
  test('renders card skeleton structure', () => {
    const { container } = render(<CardSkeleton />);
    expect(container.querySelector('.bg-cyber-card')).toBeInTheDocument();
  });

  test('has animate-pulse class', () => {
    const { container } = render(<CardSkeleton />);
    const animatedDiv = container.querySelector('.animate-pulse');
    expect(animatedDiv).toBeInTheDocument();
  });
});

describe('MapSkeleton', () => {
  test('renders map skeleton with loading message', () => {
    render(<MapSkeleton />);
    expect(screen.getByText('Loading map data...')).toBeInTheDocument();
  });

  test('renders spinner in map skeleton', () => {
    const { container } = render(<MapSkeleton />);
    const spinner = container.querySelector('.animate-spin');
    expect(spinner).toBeInTheDocument();
  });

  test('has correct height class', () => {
    const { container } = render(<MapSkeleton />);
    const mapContainer = container.querySelector('.h-96');
    expect(mapContainer).toBeInTheDocument();
  });
});
