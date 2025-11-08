import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import CopyButton from '../CopyButton';

// Mock clipboard API
const mockClipboard = {
  writeText: jest.fn(() => Promise.resolve()),
};
Object.assign(navigator, { clipboard: mockClipboard });

describe('CopyButton', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test('renders with default label', () => {
    render(<CopyButton text="test text" />);
    expect(screen.getByText('Copy')).toBeInTheDocument();
  });

  test('renders with custom label', () => {
    render(<CopyButton text="test text" label="Copy to Clipboard" />);
    expect(screen.getByText('Copy to Clipboard')).toBeInTheDocument();
  });

  test('copies text to clipboard when clicked', async () => {
    render(<CopyButton text="test text to copy" />);

    const button = screen.getByRole('button');
    fireEvent.click(button);

    expect(mockClipboard.writeText).toHaveBeenCalledWith('test text to copy');
  });

  test('shows "Copied!" message after successful copy', async () => {
    render(<CopyButton text="test text" />);

    const button = screen.getByRole('button');
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Copied!')).toBeInTheDocument();
    });
  });

  test('reverts to original label after 2 seconds', async () => {
    jest.useFakeTimers();
    render(<CopyButton text="test text" label="Copy" />);

    const button = screen.getByRole('button');
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Copied!')).toBeInTheDocument();
    });

    // Fast-forward time by 2 seconds
    jest.advanceTimersByTime(2000);

    await waitFor(() => {
      expect(screen.getByText('Copy')).toBeInTheDocument();
    });

    jest.useRealTimers();
  });

  test('button is disabled while showing copied state', async () => {
    render(<CopyButton text="test text" />);

    const button = screen.getByRole('button');
    fireEvent.click(button);

    await waitFor(() => {
      expect(button).toBeDisabled();
    });
  });

  test('handles clipboard error gracefully', async () => {
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => {});
    mockClipboard.writeText.mockRejectedValueOnce(new Error('Clipboard error'));

    render(<CopyButton text="test text" />);

    const button = screen.getByRole('button');
    fireEvent.click(button);

    await waitFor(() => {
      expect(consoleError).toHaveBeenCalled();
    });

    consoleError.mockRestore();
  });

  test('applies custom className', () => {
    render(<CopyButton text="test" className="custom-class" />);
    const button = screen.getByRole('button');
    expect(button).toHaveClass('custom-class');
  });

  test('uses custom icon size', () => {
    const { container } = render(<CopyButton text="test" size={24} />);
    const icon = container.querySelector('svg');
    expect(icon).toHaveAttribute('width', '24');
    expect(icon).toHaveAttribute('height', '24');
  });
});
