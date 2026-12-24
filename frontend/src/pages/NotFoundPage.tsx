import React from 'react';
import { Link } from 'react-router-dom';
import { ShieldQuestion } from 'lucide-react';

export const NotFoundPage: React.FC = () => (
  <div className="min-h-screen flex items-center justify-center bg-[#F6F7F9] p-6">
    <div className="bg-white border border-[#E4E7EC] rounded-lg p-8 max-w-md w-full text-center shadow-[0_1px_2px_rgba(16,24,40,0.04)]">
      <div className="w-11 h-11 rounded-full bg-slate-100 border border-slate-200 flex items-center justify-center text-slate-500 mx-auto mb-4">
        <ShieldQuestion className="w-5 h-5" />
      </div>
      <p className="text-xs font-mono font-semibold uppercase tracking-wider text-slate-500">404 Not Found</p>
      <h1 className="text-lg font-semibold text-slate-900 mt-1">Page does not exist</h1>
      <p className="text-xs text-slate-500 mt-2">
        The route you requested could not be found in the ZeroGate console.
      </p>
      <Link
        to="/"
        className="inline-flex items-center justify-center mt-5 px-4 py-2 text-xs font-medium bg-[#1D4ED8] hover:bg-[#1E40AF] text-white rounded-md transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500/30"
      >
        Back to Overview
      </Link>
    </div>
  </div>
);
