import React from 'react';
import { ShieldAlert, RotateCcw } from 'lucide-react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
  isPermissionError: boolean;
}

export class FirestoreErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '', isPermissionError: false };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    const raw = error?.message || 'Unexpected application error.';
    let friendly = raw;
    let isPerm = false;
    try {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.operationType && parsed.error) {
        isPerm = String(parsed.error).toLowerCase().includes('permission');
        friendly = `Firestore ${parsed.operationType.toUpperCase()} on "${parsed.path || 'unknown'}": ${parsed.error}`;
      }
    } catch {
      // Plain error message
    }
    return {
      hasError: true,
      message: friendly,
      isPermissionError: isPerm,
    };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    console.error('AegisCore ErrorBoundary caught:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
          <div className="max-w-lg w-full bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-2 text-amber-400">
              <ShieldAlert className="w-5 h-5 shrink-0" />
              <h2 className="text-sm font-bold text-slate-100">
                {this.state.isPermissionError
                  ? 'Firestore Security Policy Notice'
                  : 'Workspace Recovery Triggered'}
              </h2>
            </div>
            <p className="text-xs font-mono text-slate-300 leading-relaxed break-words bg-slate-950 border border-slate-800 rounded-lg p-3">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false, message: '', isPermissionError: false })}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Resume Workspace</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
