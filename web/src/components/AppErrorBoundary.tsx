import { Component, type ErrorInfo, type ReactNode } from 'react';
import { IconBlock, IconRewind } from './Icons';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  errorMessage: string;
}

export class AppErrorBoundary extends Component<Props, State> {
  state: State = {
    hasError: false,
    errorMessage: '',
  };

  static getDerivedStateFromError(error: Error): State {
    return {
      hasError: true,
      errorMessage: error.message || 'Unexpected interface error.',
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('Forkline render error:', error, info.componentStack);
  }

  private readonly handleReset = (): void => {
    this.setState({ hasError: false, errorMessage: '' });
  };

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="error-boundary-shell" role="alert">
          <div className="error-boundary-card">
            <div className="recovery-banner-left">
              <IconBlock className="runtime-glyph--warn" size={18} />
              <h1>Console recovery required</h1>
            </div>
            <p className="confirm-inline-text">{this.state.errorMessage}</p>
            <div className="confirm-inline-actions">
              <button type="button" className="btn btn-primary" onClick={this.handleReset}>
                <IconRewind size={14} />
                <span>Reload workspace</span>
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
