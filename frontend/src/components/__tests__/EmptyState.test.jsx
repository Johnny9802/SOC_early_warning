import { render, screen, fireEvent } from '@testing-library/react';
import EmptyState from '../EmptyState';
import { AlertCircle } from 'lucide-react';

describe('EmptyState', () => {
  test('renders title correctly', () => {
    render(<EmptyState title="No Data Available" />);
    expect(screen.getByText('No Data Available')).toBeInTheDocument();
  });

  test('renders description when provided', () => {
    render(
      <EmptyState
        title="No Results"
        description="Try adjusting your filters to see more results"
      />
    );
    expect(screen.getByText('Try adjusting your filters to see more results')).toBeInTheDocument();
  });

  test('does not render description when not provided', () => {
    const { container } = render(<EmptyState title="No Data" />);
    const descriptions = container.querySelectorAll('p');
    expect(descriptions.length).toBe(0);
  });

  test('renders icon when provided', () => {
    const { container } = render(
      <EmptyState icon={AlertCircle} title="No Data" />
    );
    const svgElement = container.querySelector('svg');
    expect(svgElement).toBeInTheDocument();
  });

  test('does not render icon when not provided', () => {
    const { container } = render(<EmptyState title="No Data" />);
    const iconContainer = container.querySelector('.rounded-full');
    expect(iconContainer).not.toBeInTheDocument();
  });

  test('renders button actions correctly', () => {
    const handleClick = jest.fn();
    const actions = [
      { label: 'Reset Filters', onClick: handleClick, primary: true }
    ];

    render(<EmptyState title="No Data" actions={actions} />);

    const button = screen.getByRole('button', { name: 'Reset Filters' });
    expect(button).toBeInTheDocument();

    fireEvent.click(button);
    expect(handleClick).toHaveBeenCalledTimes(1);
  });

  test('renders link actions correctly', () => {
    const actions = [
      { label: 'Learn More', href: '/docs', external: false }
    ];

    render(<EmptyState title="No Data" actions={actions} />);

    const link = screen.getByRole('link', { name: 'Learn More' });
    expect(link).toBeInTheDocument();
    expect(link).toHaveAttribute('href', '/docs');
  });

  test('renders external link with correct attributes', () => {
    const actions = [
      { label: 'External Link', href: 'https://example.com', external: true }
    ];

    render(<EmptyState title="No Data" actions={actions} />);

    const link = screen.getByRole('link', { name: 'External Link' });
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });

  test('renders multiple actions', () => {
    const handleClick1 = jest.fn();
    const handleClick2 = jest.fn();
    const actions = [
      { label: 'Action 1', onClick: handleClick1, primary: true },
      { label: 'Action 2', onClick: handleClick2, primary: false }
    ];

    render(<EmptyState title="No Data" actions={actions} />);

    expect(screen.getByRole('button', { name: 'Action 1' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Action 2' })).toBeInTheDocument();
  });

  test('primary action has correct styling', () => {
    const actions = [
      { label: 'Primary Action', onClick: jest.fn(), primary: true }
    ];

    render(<EmptyState title="No Data" actions={actions} />);

    const button = screen.getByRole('button', { name: 'Primary Action' });
    expect(button).toHaveClass('bg-cyber-primary');
  });

  test('secondary action has correct styling', () => {
    const actions = [
      { label: 'Secondary Action', onClick: jest.fn(), primary: false }
    ];

    render(<EmptyState title="No Data" actions={actions} />);

    const button = screen.getByRole('button', { name: 'Secondary Action' });
    expect(button).toHaveClass('bg-cyber-card');
  });

  test('applies custom className', () => {
    const { container } = render(
      <EmptyState title="No Data" className="custom-class" />
    );
    const mainDiv = container.firstChild;
    expect(mainDiv).toHaveClass('custom-class');
  });

  test('does not render actions container when actions array is empty', () => {
    const { container } = render(<EmptyState title="No Data" actions={[]} />);
    const actionsContainer = container.querySelector('.flex.flex-wrap');
    expect(actionsContainer).not.toBeInTheDocument();
  });
});
