import * as React from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '../../components/ui/card'
import { Button } from '../../components/ui/button'
import { Input, Label } from '../../components/ui/input'
import { Select, SelectItem } from '../../components/ui/select'
import { Badge } from '../../components/ui/badge'
import { Switch } from '../../components/ui/switch'
import { api, ApiError } from '../../lib/api'
import type { AdminExternalIdPPayload, AdminExternalIdPState } from '../../lib/api-types'
import { useI18n } from '../../i18n'
import { useToast } from '../../components/ui/toast'
import { cn, secretPlaceholder } from '../../lib/utils'
import {
  Building2, Save, Copy, Check, Loader2, AlertTriangle, RefreshCw,
} from 'lucide-react'

interface SSOForm {
  enabled: boolean
  displayName: string
  logoUrl: string
  issuerUrl: string
  clientId: string
  clientSecret: string
  authMethod: string
  scopes: string
  usernameClaim: string
  emailClaim: string
  nameClaim: string
  groupsClaim: string
  autoProvision: boolean
  useProxy: boolean
}

const EMPTY_FORM: SSOForm = {
  enabled: false,
  displayName: '',
  logoUrl: '',
  issuerUrl: '',
  clientId: '',
  clientSecret: '',
  authMethod: 'client_secret_post',
  scopes: 'openid profile email',
  usernameClaim: 'preferred_username',
  emailClaim: 'email',
  nameClaim: 'name',
  groupsClaim: 'groups',
  autoProvision: true,
  useProxy: false,
}

function toForm(d: AdminExternalIdPState): SSOForm {
  return {
    enabled: !!d.enabled,
    displayName: d.displayName ?? '',
    logoUrl: d.logoUrl ?? '',
    issuerUrl: d.issuerUrl ?? '',
    clientId: d.clientId ?? '',
    clientSecret: '',
    authMethod: d.authMethod || 'client_secret_post',
    scopes: (d.scopes && d.scopes.length > 0 ? d.scopes : ['openid', 'profile', 'email']).join(' '),
    usernameClaim: d.usernameClaim || 'preferred_username',
    emailClaim: d.emailClaim || 'email',
    nameClaim: d.nameClaim || 'name',
    groupsClaim: d.groupsClaim || 'groups',
    autoProvision: !!d.autoProvision,
    useProxy: !!d.useProxy,
  }
}

function SwitchRow({ label, desc, checked, onChange, divider = true }: {
  label: string; desc?: string; checked?: boolean; onChange: () => void; divider?: boolean
}) {
  return (
    <div className={cn('flex items-center justify-between py-3', divider && 'border-b last:border-0')}>
      <div className="pr-4">
        <div className="text-sm font-medium">{label}</div>
        {desc && <div className="mt-0.5 text-xs text-muted-foreground">{desc}</div>}
      </div>
      <Switch checked={!!checked} onCheckedChange={onChange} />
    </div>
  )
}

function CopyValue({ label, value }: { label: string; value: string }) {
  const { t } = useI18n()
  const { toast } = useToast()
  const [copied, setCopied] = React.useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
      toast({ type: 'success', title: t('admin.sso.copied') })
    } catch { /* 非安全上下文下剪贴板不可用，忽略 */ }
  }
  return (
    <div className="rounded-md border bg-muted/20 p-3">
      <div className="text-xs font-medium text-muted-foreground">{label}</div>
      <div className="mt-1 flex items-center gap-2">
        <code className="min-w-0 flex-1 break-all font-mono text-xs">{value || '—'}</code>
        {value && (
          <Button size="sm" variant="ghost" onClick={() => void copy()} aria-label={t('admin.sso.copy')} title={t('admin.sso.copy')}>
            {copied ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
          </Button>
        )}
      </div>
    </div>
  )
}

export function ExternalIdPSection() {
  const { t } = useI18n()
  const qc = useQueryClient()
  const { toast } = useToast()
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['admin', 'external-idp'],
    queryFn: () => api.adminExternalIdP<AdminExternalIdPState>(),
  })

  const [form, setForm] = React.useState<SSOForm>({ ...EMPTY_FORM })
  const dirtyRef = React.useRef(false)
  const formRef = React.useRef(form)
  formRef.current = form

  React.useEffect(() => {
    if (!data) return
    if (!dirtyRef.current) {
      setForm(toForm(data))
      formRef.current = toForm(data)
    }
  }, [data])

  const update = (patch: Partial<SSOForm>) => {
    dirtyRef.current = true
    setForm((prev) => ({ ...prev, ...patch }))
  }

  const save = useMutation({
    mutationFn: () => {
      const f = formRef.current
      const body: AdminExternalIdPPayload = {
        enabled: f.enabled,
        displayName: f.displayName.trim(),
        logoUrl: f.logoUrl.trim(),
        issuerUrl: f.issuerUrl.trim(),
        clientId: f.clientId.trim(),
        authMethod: f.authMethod,
        scopes: f.scopes.split(/\s+/).map((s) => s.trim()).filter(Boolean),
        usernameClaim: f.usernameClaim.trim(),
        emailClaim: f.emailClaim.trim(),
        nameClaim: f.nameClaim.trim(),
        groupsClaim: f.groupsClaim.trim(),
        autoProvision: f.autoProvision,
        useProxy: f.useProxy,
      }
      if (f.clientSecret) body.clientSecret = f.clientSecret
      return api.adminUpdateExternalIdP<AdminExternalIdPState>(body)
    },
    onSuccess: (saved) => {
      dirtyRef.current = false
      formRef.current = { ...formRef.current, clientSecret: '' }
      setForm((prev) => ({ ...prev, clientSecret: '' }))
      if (saved) {
        formRef.current = toForm(saved)
        setForm(toForm(saved))
      }
      qc.invalidateQueries({ queryKey: ['admin', 'external-idp'] })
      qc.invalidateQueries({ queryKey: ['login-policy'] })
      qc.invalidateQueries({ queryKey: ['login-providers'] })
      toast({ type: 'success', title: t('admin.sso.saveSuccess') })
    },
    onError: (e) => {
      if (e instanceof ApiError && e.code === 'proxy.not_configured') {
        toast({ type: 'error', title: t('admin.providers.proxyMissingTitle'), description: t('admin.providers.proxyMissingDesc') })
      } else {
        toast({ type: 'error', title: t('admin.sso.saveFailed'), description: e instanceof ApiError ? e.message : '' })
      }
    },
  })

  if (isLoading) {
    return (
      <Card>
        <CardContent className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
          <Loader2 className="size-4 animate-spin" /> {t('common.loading')}
        </CardContent>
      </Card>
    )
  }
  if (isError) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center gap-3 py-12 text-sm text-muted-foreground">
          <span className="inline-flex items-center gap-2 text-destructive">
            <AlertTriangle className="size-4" /> {t('common.loadFailed')}
          </span>
          <Button variant="outline" size="sm" onClick={() => refetch()}>
            <RefreshCw className="size-4" /> {t('common.retry')}
          </Button>
        </CardContent>
      </Card>
    )
  }

  const env = data?.envOverride ?? {}
  const envOverridden = !!(env.issuerUrl || env.clientId || env.clientSecret)

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Building2 className="size-4" /> {t('admin.sso.title')}
              </CardTitle>
              <CardDescription className="mt-1.5">{t('admin.sso.desc')}</CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={data?.enabled ? 'default' : 'outline'}>
                {data?.enabled ? t('common.enabled') : t('common.disabled')}
              </Badge>
              <Badge variant={data?.ready ? 'default' : 'secondary'}>
                {data?.ready ? t('admin.sso.ready') : t('admin.sso.notReady')}
              </Badge>
              <Badge variant={data?.secretSet ? 'default' : 'outline'}>
                {data?.secretSet ? t('admin.sso.secretConfigured') : t('admin.sso.secretNotConfigured')}
              </Badge>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <CopyValue label={t('admin.sso.callbackUrl')} value={data?.callbackUrl ?? ''} />
            <CopyValue label={t('admin.sso.discoveryUrl')} value={data?.discoveryUrl ?? ''} />
          </div>
          {envOverridden && (
            <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
              <div>
                <div className="font-medium">{t('admin.sso.envOverrideTitle')}</div>
                <div className="mt-0.5">{t('admin.sso.envOverrideDesc')}</div>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('admin.sso.configTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{t('admin.sso.displayName')}</Label>
              <Input
                value={form.displayName}
                onChange={(e) => update({ displayName: e.target.value })}
                placeholder={t('admin.sso.displayNamePlaceholder')}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{t('admin.sso.logoUrl')}</Label>
              <Input
                value={form.logoUrl}
                onChange={(e) => update({ logoUrl: e.target.value })}
                placeholder={t('admin.sso.logoUrlPlaceholder')}
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <Label>{t('admin.sso.issuerUrl')}</Label>
            <Input
              value={form.issuerUrl}
              onChange={(e) => update({ issuerUrl: e.target.value })}
              placeholder={t('admin.sso.issuerUrlPlaceholder')}
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{t('admin.sso.clientId')}</Label>
              <Input
                value={form.clientId}
                onChange={(e) => update({ clientId: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label>{t('admin.sso.clientSecret')}</Label>
              <Input
                type="password"
                autoComplete="new-password"
                value={form.clientSecret}
                placeholder={secretPlaceholder(!!data?.secretSet, t('common.secretPlaceholder'))}
                onChange={(e) => update({ clientSecret: e.target.value })}
              />
              <p className="text-xs text-muted-foreground">
                {data?.secretSet ? t('admin.sso.secretConfigured') : t('admin.sso.secretNotConfigured')}
              </p>
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label>{t('admin.sso.authMethod')}</Label>
              <Select value={form.authMethod} onValueChange={(v) => update({ authMethod: v })}>
                <SelectItem value="client_secret_post">{t('admin.sso.authMethodPost')}</SelectItem>
                <SelectItem value="client_secret_basic">{t('admin.sso.authMethodBasic')}</SelectItem>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>{t('admin.sso.scopes')}</Label>
              <Input
                value={form.scopes}
                onChange={(e) => update({ scopes: e.target.value })}
                placeholder={t('admin.sso.scopesPlaceholder')}
              />
            </div>
          </div>

          <div className="space-y-3 rounded-lg border bg-muted/10 p-4">
            <div className="text-sm font-medium">{t('admin.sso.claimsTitle')}</div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>{t('admin.sso.usernameClaim')}</Label>
                <Input value={form.usernameClaim} onChange={(e) => update({ usernameClaim: e.target.value })} placeholder="preferred_username" />
              </div>
              <div className="space-y-1.5">
                <Label>{t('admin.sso.emailClaim')}</Label>
                <Input value={form.emailClaim} onChange={(e) => update({ emailClaim: e.target.value })} placeholder="email" />
              </div>
              <div className="space-y-1.5">
                <Label>{t('admin.sso.nameClaim')}</Label>
                <Input value={form.nameClaim} onChange={(e) => update({ nameClaim: e.target.value })} placeholder="name" />
              </div>
              <div className="space-y-1.5">
                <Label>{t('admin.sso.groupsClaim')}</Label>
                <Input value={form.groupsClaim} onChange={(e) => update({ groupsClaim: e.target.value })} placeholder="groups" />
              </div>
            </div>
          </div>

          <div className="rounded-lg border bg-muted/20 px-4">
            <SwitchRow
              label={t('admin.sso.enabled')}
              desc={t('admin.sso.enabledDesc')}
              checked={form.enabled}
              onChange={() => update({ enabled: !form.enabled })}
            />
            <SwitchRow
              label={t('admin.sso.autoProvision')}
              desc={t('admin.sso.autoProvisionDesc')}
              checked={form.autoProvision}
              onChange={() => update({ autoProvision: !form.autoProvision })}
            />
            <SwitchRow
              label={t('admin.sso.useProxy')}
              desc={t('admin.sso.useProxyDesc')}
              checked={form.useProxy}
              onChange={() => update({ useProxy: !form.useProxy })}
              divider={false}
            />
          </div>

          <div className="flex justify-end">
            <Button onClick={() => save.mutate()} disabled={save.isPending}>
              {save.isPending ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />} {t('common.save')}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
