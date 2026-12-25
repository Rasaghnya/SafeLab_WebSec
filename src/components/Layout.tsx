import { useState, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  CalendarClock,
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Plus,
  ShieldCheck,
  Webhook,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';

interface NavItem {
  label: string;
  to: string;
  icon: typeof LayoutDashboard;
  match: (pathname: string) => boolean;
}

const NAV_ITEMS: NavItem[] = [
  { label: 'Dashboard', to: '/', icon: LayoutDashboard, match: (p) => p === '/' },
  { label: 'New Scan', to: '/scan/new', icon: Plus, match: (p) => p.startsWith('/scan/new') },
  {
    label: 'Scan History',
    to: '/history',
    icon: History,
    match: (p) => p.startsWith('/history') || p.startsWith('/scans/'),
  },
  { label: 'Reports', to: '/reports', icon: FileText, match: (p) => p.startsWith('/reports') },
  { label: 'Schedules', to: '/schedules', icon: CalendarClock, match: (p) => p.startsWith('/schedules') },
  { label: 'Webhook Alerts', to: '/alerts', icon: Webhook, match: (p) => p.startsWith('/alerts') },
];

function getBreadcrumb(pathname: string): string {
  if (pathname === '/') return 'Dashboard';
  if (pathname.startsWith('/scan/new')) return 'New Scan';
  if (pathname.includes('/findings/')) return 'Finding Details';
  if (pathname.startsWith('/scans/')) return 'Scan Results';
  if (pathname.startsWith('/history')) return 'Scan History';
  if (pathname.startsWith('/reports')) return 'Reports';
  if (pathname.startsWith('/schedules')) return 'Scheduled Scans';
  if (pathname.startsWith('/alerts')) return 'Webhook Alerts';
  return 'Overview';
}

export function Layout({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  const { user, logout } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  const sidebarContent = (
    <div className="flex h-full flex-col bg-[#0e1526] border-r border-[#1f2a3e]">
      <div className="flex h-16 items-center justify-between px-5 border-b border-[#1f2a3e]">
        <Link
          to="/"
          onClick={() => setMobileOpen(false)}
          className="flex items-center gap-2.5 text-slate-100 whitespace-nowrap shrink-0"
        >
          <ShieldCheck className="w-5 h-5 text-sky-400 shrink-0" aria-hidden="true" />
          <span className="font-display text-lg font-semibold tracking-tight">SafeLab</span>
        </Link>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden text-slate-400 hover:text-slate-100 cursor-pointer"
          aria-label="Close navigation menu"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-5 space-y-1" aria-label="Main navigation">
        {NAV_ITEMS.map((item) => {
          const active = item.match(pathname);
          const Icon = item.icon;
          return (
            <Link
              key={item.to}
              to={item.to}
              onClick={() => setMobileOpen(false)}
              className={`flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                active
                  ? 'bg-sky-500/12 text-sky-300'
                  : 'text-slate-300 hover:bg-[#162033] hover:text-slate-100'
              }`}
            >
              <Icon
                className={`w-4 h-4 shrink-0 ${active ? 'text-sky-400' : 'text-slate-400'}`}
                aria-hidden="true"
              />
              <span>{item.label}</span>
            </Link>
          );
        })}
      </nav>

      {/* Signed-in user footer */}
      <div className="border-t border-[#1f2a3e] p-4 space-y-3">
        {user && (
          <div className="flex items-center gap-2.5 min-w-0">
            {user.photoURL ? (
              <img
                src={user.photoURL}
                alt={user.displayName ?? 'User avatar'}
                referrerPolicy="no-referrer"
                className="w-8 h-8 rounded-full border border-[#2a3852] shrink-0 object-cover"
              />
            ) : (
              <div className="w-8 h-8 rounded-full bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-xs font-semibold text-sky-300 shrink-0">
                {(user.displayName ?? user.email ?? 'U').slice(0, 1).toUpperCase()}
              </div>
            )}
            <div className="min-w-0 flex-1">
              <p className="text-xs font-medium text-slate-200 truncate">
                {user.displayName ?? 'SafeLab User'}
              </p>
              <p className="text-[11px] text-slate-400 truncate">{user.email}</p>
            </div>
          </div>
        )}
        <button
          type="button"
          onClick={() => void logout()}
          className="w-full inline-flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-300 border border-[#26324a] hover:bg-[#162033] hover:text-white rounded-md transition-colors cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
          Sign out
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#0b1120] text-slate-100 flex">
      <aside className="hidden lg:block w-60 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-64 h-full z-50">{sidebarContent}</div>
          <div
            className="flex-1 bg-slate-950/70"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-16 border-b border-[#1f2a3e] bg-[#0b1120]/95 backdrop-blur-sm px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 text-slate-300 hover:text-white rounded-md hover:bg-[#162033] cursor-pointer"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 whitespace-nowrap">SafeLab</span>
              <span className="text-slate-600" aria-hidden="true">/</span>
              <span className="font-medium text-slate-100 truncate">{getBreadcrumb(pathname)}</span>
            </div>
          </div>

          <Link
            to="/scan/new"
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>New Scan</span>
          </Link>
        </header>

        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 lg:py-8 max-w-[1280px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
