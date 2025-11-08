import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { ToastProvider, useToast } from '../Toast';

// Test component that uses the toast hook
function TestComponent() {
  const toast = useToast();

  return (
    <div>
      <button onClick={() => toast.success('Success message')}>Show Success</button>
      <button onClick={() => toast.error('Error message')}>Show Error</button>
      <button onClick={() => toast.warning('Warning message')}>Show Warning</button>
      <button onClick={() => toast.info('Info message')}>Show Info</button>
      <button onClick={() => toast.success('With Title', { title: 'Success Title', details: 'Some details' })}>
        Show With Title
      </button>
    </div>
  );
}

describe('ToastProvider', () => {
  test('throws error when useToast is used outside provider', () => {
    // Suppress console error for this test
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => {});

    // Test component that tries to use useToast
    function BadComponent() {
      useToast();
      return null;
    }

    expect(() => {
      render(<BadComponent />);
    }).toThrow();

    consoleError.mockRestore();
  });

  test('renders children correctly', () => {
    render(
      <ToastProvider>
        <div>Test Content</div>
      </ToastProvider>
    );
    expect(screen.getByText('Test Content')).toBeInTheDocument();
  });
});

describe('Toast functionality', () => {
  beforeEach(() => {
    jest.useFakeTimers();
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  test('shows success toast', async () => {
    render(
      <ToastProvider>
        <TestComponent />
      </ToastProvider>
    );

    const button = screen.getByRole('button', { name: 'Show Success' });
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Success message')).toBeInTheDocument();
    });
  });

  test('shows error toast', async () => {
    render(
      <ToastProvider>
        <TestComponent />
      </ToastProvider>
    );

    const button = screen.getByRole('button', { name: 'Show Error' });
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Error message')).toBeInTheDocument();
    });
  });

  test('shows warning toast', async () => {
    render(
      <ToastProvider>
        <TestComponent />
      </ToastProvider>
    );

    const button = screen.getByRole('button', { name: 'Show Warning' });
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Warning message')).toBeInTheDocument();
    });
  });

  test('shows info toast', async () => {
    render(
      <ToastProvider>
        <TestComponent />
      </ToastProvider>
    );

    const button = screen.getByRole('button', { name: 'Show Info' });
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Info message')).toBeInTheDocument();
    });
  });

  test('shows toast with title and details', async () => {
    render(
      <ToastProvider>
        <TestComponent />
      </ToastProvider>
    );

    const button = screen.getByRole('button', { name: 'Show With Title' });
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Success Title')).toBeInTheDocument();
      expect(screen.getByText('With Title')).toBeInTheDocument();
      expect(screen.getByText('Some details')).toBeInTheDocument();
    });
  });

  test('closes toast when close button is clicked', async () => {
    render(
      <ToastProvider>
        <TestComponent />
      </ToastProvider>
    );

    const button = screen.getByRole('button', { name: 'Show Success' });
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Success message')).toBeInTheDocument();
    });

    const closeButton = screen.getByRole('button', { name: '' });
    fireEvent.click(closeButton);

    // Wait for animation to complete
    act(() => {
      jest.advanceTimersByTime(300);
    });

    await waitFor(() => {
      expect(screen.queryByText('Success message')).not.toBeInTheDocument();
    });
  });

  test('auto-dismisses toast after duration', async () => {
    render(
      <ToastProvider>
        <TestComponent />
      </ToastProvider>
    );

    const button = screen.getByRole('button', { name: 'Show Success' });
    fireEvent.click(button);

    await waitFor(() => {
      expect(screen.getByText('Success message')).toBeInTheDocument();
    });

    // Fast-forward time past the default duration (5000ms) plus animation (300ms)
    act(() => {
      jest.advanceTimersByTime(5300);
    });

    await waitFor(() => {
      expect(screen.queryByText('Success message')).not.toBeInTheDocument();
    });
  });

  test('shows multiple toasts simultaneously', async () => {
    render(
      <ToastProvider>
        <TestComponent />
      </ToastProvider>
    );

    const successButton = screen.getByRole('button', { name: 'Show Success' });
    const errorButton = screen.getByRole('button', { name: 'Show Error' });

    fireEvent.click(successButton);
    fireEvent.click(errorButton);

    await waitFor(() => {
      expect(screen.getByText('Success message')).toBeInTheDocument();
      expect(screen.getByText('Error message')).toBeInTheDocument();
    });
  });
});
