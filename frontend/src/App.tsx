import { Navigate, Route, Routes } from 'react-router-dom'
import type { ReactNode } from 'react'
import { hasResourcePermission, useAuth } from './auth'
import Layout from './components/Layout'
import { Spinner } from './components/ui'
import ApplicationDetail from './pages/ApplicationDetail'
import AccessManagement from './pages/AccessManagement'
import AuditLogs from './pages/Audit'
import Dashboard from './pages/Dashboard'
import Entities from './pages/Entities'
import Login from './pages/Login'
import Policies from './pages/Policies'
import GatePolicies from './pages/GatePolicies'
import CustomPolicies from './pages/CustomPolicies'
import ChangePassword from './pages/ChangePassword'
import ThemeToggle from './components/ThemeToggle'

function Protected() {
  const { user, loading } = useAuth()
  if (loading) return <Spinner />
  if (!user) return <Navigate to="/login" replace />
  return user.must_change_password ? <Navigate to="/change-password" replace /> : <Layout />
}

function PasswordChangeOnly() {
  const { user, loading } = useAuth()
  if (loading) return <Spinner />
  if (!user) return <Navigate to="/login" replace />
  return user.must_change_password ? <ChangePassword /> : <Navigate to="/" replace />
}

function Home() {
  const { user } = useAuth()
  if (user?.role === 'ADMIN') return <Dashboard />
  const permissions = user?.permissions ?? []
  if (hasResourcePermission(permissions, 'policies')) return <Navigate to="/policies" replace />
  if (hasResourcePermission(permissions, 'custom-policies')) return <Navigate to="/custom-policies" replace />
  if (hasResourcePermission(permissions, 'gates')) return <Navigate to="/gates" replace />
  return <Navigate to="/applications" replace />
}

function AdminOnly({ children }: { children: ReactNode }) {
  const { user } = useAuth()
  return user?.role === 'ADMIN' ? children : <Navigate to="/policies" replace />
}

export default function App() {
  return <><ThemeToggle /><Routes>
    <Route path="/login" element={<Login />} />
    <Route path="/change-password" element={<PasswordChangeOnly />} />
    <Route element={<Protected />}>
      <Route index element={<Home />} />
      <Route path="applications" element={<Entities kind="applications" />} />
      <Route path="applications/:id" element={<ApplicationDetail />} />
      <Route path="gates" element={<Entities kind="gates" />} />
      <Route path="gate-policies" element={<AdminOnly><GatePolicies /></AdminOnly>} />
      <Route path="custom-policies" element={<CustomPolicies />} />
      <Route path="policies" element={<Policies />} />
      <Route path="access" element={<AdminOnly><AccessManagement /></AdminOnly>} />
      <Route path="credentials" element={<Navigate to="/access?tab=credentials" replace />} />
      <Route path="audit" element={<AdminOnly><AuditLogs /></AdminOnly>} />
    </Route>
    <Route path="*" element={<Navigate to="/" replace />} />
  </Routes></>
}
