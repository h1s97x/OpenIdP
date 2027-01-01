import * as React from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '../../components/ui/card'
import { Button } from '../../components/ui/button'
import { Input, Label } from '../../components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../../components/ui/table'
import { Select, SelectItem } from '../../components/ui/select'
import { Dialog } from '../../components/ui/dialog'
import { api, ApiError } from '../../lib/api'
import type {
  AdminGroup, AdminGroupPayload, AdminGroupMember, AdminGroupRoleMapping,
} from '../../lib/api-types'
import { useI18n } from '../../i18n'
import { useToast } from '../../components/ui/toast'
import { useConfirm } from '../../components/ui/confirm'
import { formatDateTimeI18n } from '../../lib/utils'
import {
  Users, UserPlus, Plus, Pencil, Trash2, Save, Loader2, RefreshCw, AlertTriangle, ShieldCheck,
} from 'lucide-react'

interface OAuthClientItem {
  id: string
  name: string
}

const EMPTY_GROUP_FORM: AdminGroupPayload = { name: '', displayName: '', description: '' }

export function GroupsSection() {
  const { t, lang } = useI18n()
  const qc = useQueryClient()
  const { toast } = useToast()
  const { confirm: confirmDialog } = useConfirm()

  const groupsQuery = useQuery({
    queryKey: ['admin', 'groups'],
    queryFn: () => api.adminGroups<AdminGroup[]>(),
  })
  const clientsQuery = useQuery({
    queryKey: ['admin', 'oauth-clients'],
    queryFn: () => api.adminOAuthClients<OAuthClientItem[]>(),
  })
  const groups: AdminGroup[] = groupsQuery.data ?? []
  const clients: OAuthClientItem[] = clientsQuery.data ?? []

  // ---- 新建 / 编辑组 ----
  const [formOpen, setFormOpen] = React.useState(false)
  const [editing, setEditing] = React.useState<AdminGroup | null>(null)
  const [form, setForm] = React.useState<AdminGroupPayload>({ ...EMPTY_GROUP_FORM })

  const openCreate = () => {
    setEditing(null)
    setForm({ ...EMPTY_GROUP_FORM })
    setFormOpen(true)
  }
  const openEdit = (g: AdminGroup) => {
    setEditing(g)
    setForm({ name: g.name, displayName: g.displayName ?? '', description: g.description ?? '' })
    setFormOpen(true)
  }
  const closeForm = () => { setFormOpen(false); setEditing(null) }

  const invalidateGroups = () => {
    qc.invalidateQueries({ queryKey: ['admin', 'groups'] })
    qc.invalidateQueries({ queryKey: ['admin', 'client-group-mappings'] })
  }

  const saveGroup = useMutation({
    mutationFn: () => {
      const body: AdminGroupPayload = {
        name: (form.name ?? '').trim(),
        displayName: (form.displayName ?? '').trim(),
        description: (form.description ?? '').trim(),
      }
      return editing ? api.adminUpdateGroup(editing.id, body) : api.adminCreateGroup(body)
    },
    onSuccess: () => {
      invalidateGroups()
      closeForm()
      toast({ type: 'success', title: t('admin.groups.saveSuccess') })
    },
    onError: (e) => toast({ type: 'error', title: t('admin.groups.saveFailed'), description: e instanceof ApiError ? e.message : '' }),
  })

  const deleteGroup = useMutation({
    mutationFn: (id: number) => api.adminDeleteGroup(id),
    onSuccess: () => {
      invalidateGroups()
      toast({ type: 'success', title: t('admin.groups.deleted') })
    },
    onError: (e) => toast({ type: 'error', title: t('admin.groups.deleteFailed'), description: e instanceof ApiError ? e.message : '' }),
  })

  // ---- 成员管理 ----
  const [membersGroup, setMembersGroup] = React.useState<AdminGroup | null>(null)
  const [memberName, setMemberName] = React.useState('')

  const membersQuery = useQuery({
    queryKey: ['admin', 'group-members', membersGroup?.id],
    queryFn: () => api.adminGroupMembers<AdminGroupMember[]>(membersGroup!.id),
    enabled: !!membersGroup,
  })
  const members: AdminGroupMember[] = membersQuery.data ?? []

  const addMember = useMutation({
    mutationFn: () => api.adminAddGroupMember(membersGroup!.id, { username: memberName.trim() }),
    onSuccess: () => {
      setMemberName('')
      qc.invalidateQueries({ queryKey: ['admin', 'group-members', membersGroup!.id] })
      qc.invalidateQueries({ queryKey: ['admin', 'groups'] })
      toast({ type: 'success', title: t('admin.groups.memberAdded') })
    },
    onError: (e) => toast({ type: 'error', title: t('admin.groups.memberAddFailed'), description: e instanceof ApiError ? e.message : '' }),
  })

  const removeMember = useMutation({
    mutationFn: (userId: number) => api.adminRemoveGroupMember(membersGroup!.id, userId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['admin', 'group-members', membersGroup!.id] })
      qc.invalidateQueries({ queryKey: ['admin', 'groups'] })
      toast({ type: 'success', title: t('admin.groups.memberRemoved') })
    },
    onError: (e) => toast({ type: 'error', title: t('admin.groups.memberRemoveFailed'), description: e instanceof ApiError ? e.message : '' }),
  })

  // ---- 应用组 → 角色映射 ----
  const [clientId, setClientId] = React.useState('')
  React.useEffect(() => {
    const list = clientsQuery.data ?? []
    if (!clientId && list.length > 0) setClientId(list[0].id)
  }, [clientsQuery.data, clientId])

  const mappingsQuery = useQuery({
    queryKey: ['admin', 'client-group-mappings', clientId],
    queryFn: () => api.adminClientGroupMappings<AdminGroupRoleMapping[]>(clientId),
    enabled: !!clientId,
  })
  const [roles, setRoles] = React.useState<Record<number, string>>({})
  const rolesDirtyRef = React.useRef(false)

  React.useEffect(() => {
    if (!mappingsQuery.data || rolesDirtyRef.current) return
    const next: Record<number, string> = {}
    for (const m of mappingsQuery.data) next[m.groupId] = m.role
    setRoles(next)
  }, [mappingsQuery.data])

  const saveMappings = useMutation({
    mutationFn: () => {
      const mappings = groups
        .map((g) => ({ groupId: g.id, role: (roles[g.id] ?? '').trim() }))
        .filter((m) => m.role !== '')
      return api.adminUpdateClientGroupMappings(clientId, mappings)
    },
    onSuccess: () => {
      rolesDirtyRef.current = false
      qc.invalidateQueries({ queryKey: ['admin', 'client-group-mappings', clientId] })
      toast({ type: 'success', title: t('admin.groups.mappingSaved') })
    },
    onError: (e) => toast({ type: 'error', title: t('admin.groups.mappingSaveFailed'), description: e instanceof ApiError ? e.message : '' }),
  })

  const setRole = (groupId: number, role: string) => {
    rolesDirtyRef.current = true
    setRoles((prev) => ({ ...prev, [groupId]: role }))
  }

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <CardTitle className="flex items-center gap-2"><Users className="size-4" /> {t('admin.groups.title')}</CardTitle>
              <CardDescription className="mt-1.5">{t('admin.groups.desc')}</CardDescription>
            </div>
            <Button size="sm" onClick={openCreate}><Plus className="size-4" /> {t('admin.groups.create')}</Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="text-xs text-muted-foreground">{t('admin.groups.count', { count: groups.length })}</div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('admin.groups.name')}</TableHead>
                <TableHead>{t('admin.groups.displayName')}</TableHead>
                <TableHead>{t('admin.groups.description')}</TableHead>
                <TableHead>{t('admin.groups.members')}</TableHead>
                <TableHead className="text-right">{t('common.actions')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {groups.map((g) => (
                <TableRow key={g.id}>
                  <TableCell><code className="text-xs">{g.name}</code></TableCell>
                  <TableCell className="text-sm">{g.displayName || '—'}</TableCell>
                  <TableCell className="max-w-56 truncate text-xs text-muted-foreground" title={g.description ?? ''}>{g.description || '—'}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{t('admin.groups.memberCount', { count: g.memberCount ?? 0 })}</TableCell>
                  <TableCell>
                    <div className="flex justify-end gap-1">
                      <Button variant="ghost" size="icon" className="size-8" title={t('admin.groups.members')} aria-label={t('admin.groups.members')} onClick={() => { setMemberName(''); setMembersGroup(g) }}>
                        <UserPlus className="size-4" />
                      </Button>
                      <Button variant="ghost" size="icon" className="size-8" title={t('admin.groups.editTitle')} aria-label={t('admin.groups.editTitle')} onClick={() => openEdit(g)}>
                        <Pencil className="size-4" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-8 text-destructive hover:text-destructive"
                        title={t('common.delete')}
                        aria-label={t('common.delete')}
                        disabled={deleteGroup.isPending}
                        onClick={() => {
                          void confirmDialog({
                            title: t('admin.groups.deleteConfirm', { name: g.displayName || g.name }),
                            description: t('admin.groups.deleteConfirmDesc'),
                            confirmText: t('common.delete'),
                            variant: 'destructive',
                            onConfirm: async () => { await deleteGroup.mutateAsync(g.id) },
                          })
                        }}
                      >
                        <Trash2 className="size-4" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
              {groupsQuery.isError && (
                <TableRow><TableCell colSpan={5} className="py-10 text-center">
                  <div className="flex flex-col items-center gap-3 text-sm text-muted-foreground">
                    <span className="inline-flex items-center gap-2 text-destructive">
                      <AlertTriangle className="size-4" /> {t('common.loadFailed')}
                    </span>
                    <Button variant="outline" size="sm" onClick={() => groupsQuery.refetch()}>
                      <RefreshCw className="size-4" /> {t('common.retry')}
                    </Button>
                  </div>
                </TableCell></TableRow>
              )}
              {!groupsQuery.isError && !groupsQuery.isLoading && groups.length === 0 && (
                <TableRow><TableCell colSpan={5} className="py-10 text-center text-sm text-muted-foreground">{t('admin.groups.empty')}</TableCell></TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><ShieldCheck className="size-4" /> {t('admin.groups.mappingTitle')}</CardTitle>
          <CardDescription className="mt-1.5">{t('admin.groups.mappingDesc')}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {clients.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t('admin.groups.mappingNoApps')}</p>
          ) : groups.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t('admin.groups.mappingEmptyGroups')}</p>
          ) : (
            <>
              <div className="max-w-sm space-y-1.5">
                <Label>{t('admin.groups.mappingApp')}</Label>
                <Select
                  value={clientId}
                  onValueChange={(v) => {
                    rolesDirtyRef.current = false
                    setRoles({})
                    setClientId(v)
                  }}
                  className="w-full"
                  ariaLabel={t('admin.groups.mappingApp')}
                >
                  {clients.map((c) => (
                    <SelectItem key={c.id} value={c.id}>{c.name || c.id}</SelectItem>
                  ))}
                </Select>
              </div>

              {mappingsQuery.isError ? (
                <div className="flex flex-col items-center gap-3 py-8 text-sm text-muted-foreground">
                  <span className="inline-flex items-center gap-2 text-destructive">
                    <AlertTriangle className="size-4" /> {t('common.loadFailed')}
                  </span>
                  <Button variant="outline" size="sm" onClick={() => mappingsQuery.refetch()}>
                    <RefreshCw className="size-4" /> {t('common.retry')}
                  </Button>
                </div>
              ) : (
                <>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('admin.groups.mappingGroup')}</TableHead>
                        <TableHead>{t('admin.groups.mappingRole')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {groups.map((g) => (
                        <TableRow key={g.id}>
                          <TableCell>
                            <div className="text-sm font-medium">{g.displayName || g.name}</div>
                            <code className="text-xs text-muted-foreground">{g.name}</code>
                          </TableCell>
                          <TableCell>
                            <Input
                              value={roles[g.id] ?? ''}
                              onChange={(e) => setRole(g.id, e.target.value)}
                              placeholder={t('admin.groups.mappingRolePlaceholder')}
                              className="max-w-xs"
                            />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                  <div className="flex justify-end">
                    <Button onClick={() => saveMappings.mutate()} disabled={saveMappings.isPending || !clientId}>
                      {saveMappings.isPending ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />} {t('common.save')}
                    </Button>
                  </div>
                </>
              )}
            </>
          )}
        </CardContent>
      </Card>

      <Dialog
        open={formOpen}
        onClose={closeForm}
        title={editing ? t('admin.groups.editTitle') : t('admin.groups.createTitle')}
        busy={saveGroup.isPending}
        footer={
          <>
            <Button variant="outline" onClick={closeForm} disabled={saveGroup.isPending}>{t('common.cancel')}</Button>
            <Button onClick={() => saveGroup.mutate()} disabled={saveGroup.isPending || !(form.name ?? '').trim()}>
              {saveGroup.isPending ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />} {t('common.save')}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label>{t('admin.groups.name')}</Label>
            <Input
              value={form.name ?? ''}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder={t('admin.groups.namePlaceholder')}
            />
            <p className="text-xs text-muted-foreground">{t('admin.groups.nameHint')}</p>
          </div>
          <div className="space-y-1.5">
            <Label>{t('admin.groups.displayName')}</Label>
            <Input
              value={form.displayName ?? ''}
              onChange={(e) => setForm({ ...form, displayName: e.target.value })}
              placeholder={t('admin.groups.displayNamePlaceholder')}
            />
          </div>
          <div className="space-y-1.5">
            <Label>{t('admin.groups.description')}</Label>
            <Input
              value={form.description ?? ''}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              placeholder={t('admin.groups.descriptionPlaceholder')}
            />
          </div>
        </div>
      </Dialog>

      <Dialog
        open={!!membersGroup}
        onClose={() => { if (!addMember.isPending) setMembersGroup(null) }}
        title={t('admin.groups.membersTitle', { name: membersGroup?.displayName || membersGroup?.name || '' })}
        description={t('admin.groups.membersDesc')}
        busy={addMember.isPending}
        className="max-w-2xl"
        footer={<Button variant="outline" onClick={() => setMembersGroup(null)} disabled={addMember.isPending}>{t('common.close')}</Button>}
      >
        <div className="space-y-4">
          <div className="flex gap-2">
            <Input
              value={memberName}
              onChange={(e) => setMemberName(e.target.value)}
              placeholder={t('admin.groups.addMemberPlaceholder')}
              onKeyDown={(e) => { if (e.key === 'Enter' && memberName.trim() && !addMember.isPending) addMember.mutate() }}
            />
            <Button onClick={() => addMember.mutate()} disabled={addMember.isPending || !memberName.trim()}>
              {addMember.isPending ? <Loader2 className="size-4 animate-spin" /> : <UserPlus className="size-4" />} {t('admin.groups.addMember')}
            </Button>
          </div>
          <div className="overflow-hidden rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('admin.groups.member')}</TableHead>
                  <TableHead>{t('admin.groups.memberEmail')}</TableHead>
                  <TableHead>{t('admin.groups.memberSince')}</TableHead>
                  <TableHead className="text-right">{t('common.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {members.map((m) => (
                  <TableRow key={m.userId}>
                    <TableCell>
                      <div className="text-sm font-medium">{m.username || `#${m.userId}`}</div>
                      {m.displayName && <div className="text-xs text-muted-foreground">{m.displayName}</div>}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{m.email || '—'}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{m.createdAt ? formatDateTimeI18n(m.createdAt, lang) : '—'}</TableCell>
                    <TableCell>
                      <div className="flex justify-end">
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-8 text-destructive hover:text-destructive"
                          title={t('admin.groups.removeMember')}
                          aria-label={t('admin.groups.removeMember')}
                          disabled={removeMember.isPending}
                          onClick={() => {
                            void confirmDialog({
                              title: t('admin.groups.removeMemberConfirm', { name: m.username || `#${m.userId}` }),
                              confirmText: t('admin.groups.removeMember'),
                              variant: 'destructive',
                              onConfirm: async () => { await removeMember.mutateAsync(m.userId) },
                            })
                          }}
                        >
                          <Trash2 className="size-4" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
                {membersQuery.isLoading && (
                  <TableRow><TableCell colSpan={4} className="py-8 text-center text-sm text-muted-foreground">
                    <span className="inline-flex items-center gap-2"><Loader2 className="size-4 animate-spin" /> {t('common.loading')}</span>
                  </TableCell></TableRow>
                )}
                {membersQuery.isError && (
                  <TableRow><TableCell colSpan={4} className="py-8 text-center text-sm text-muted-foreground">
                    <span className="inline-flex items-center gap-2 text-destructive">
                      <AlertTriangle className="size-4" /> {t('common.loadFailed')}
                    </span>
                  </TableCell></TableRow>
                )}
                {!membersQuery.isLoading && !membersQuery.isError && members.length === 0 && (
                  <TableRow><TableCell colSpan={4} className="py-8 text-center text-sm text-muted-foreground">{t('admin.groups.membersEmpty')}</TableCell></TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        </div>
      </Dialog>
    </div>
  )
}
