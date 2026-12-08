import React, { useState, useEffect } from 'react';
import api from '../../api';
import StudentDetailViewer from './StudentDetailViewer';
import { Button } from '../ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { anzahl } from '../../utils/anzahl';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { Badge } from '../ui/badge';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../ui/table';
import { Checkbox } from '../ui/checkbox';
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '../ui/alert-dialog';
import { ExportColumnsDialog } from '../shared/ExportColumnsDialog';
import { useBildungsgangAnsicht } from '../../hooks/BildungsgangAnsicht';
import { toast } from 'sonner';
import { Users, Eye, Trash2, Plus, ArrowUp, ArrowDown, X, Download, Tablet, AlertTriangle } from 'lucide-react';
import { sleep, withRateLimitRetry, isRateLimitError, BATCH_REQUEST_DELAY_MS } from '../../utils/batchRequest';

import { downloadBlob } from '../../utils/download';
const StudentsManagement = () => {
  // Die Ansicht wird in der Kopfzeile eingestellt und gilt für die ganze Anwendung.
  const { ansichtBildungsgang, auswaehlbar, meine, laedt: bildungsgaengeLaden } = useBildungsgangAnsicht();

  const [students, setStudents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedStudentId, setSelectedStudentId] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [availableIPads, setAvailableIPads] = useState([]);

  // Autocomplete states (now dialog-based)
  const [searchDialogOpen, setSearchDialogOpen] = useState(false);
  const [searchDialogStudentId, setSearchDialogStudentId] = useState(null);
  const [ipadSearchQuery, setIpadSearchQuery] = useState('');

  // Filter states
  const [studentVornameFilter, setStudentVornameFilter] = useState('');
  const [studentNachnameFilter, setStudentNachnameFilter] = useState('');
  const [studentKlasseFilter, setStudentKlasseFilter] = useState('');
  const [studentItnrFilter, setStudentItnrFilter] = useState('');
  // 'all' | 'assigned' | 'free' - "zugeordnet" / "nicht zugeordnet" (bewusst NICHT aktiv/inaktiv benannt)
  const [assignedFilter, setAssignedFilter] = useState('all');

  // Active assignments (for Vertragswarnung, IT-Nr-Filter und Batch-Auflösen)
  const [assignments, setAssignments] = useState([]);

  // Sort states
  const [sortField, setSortField] = useState(null);
  const [sortDirection, setSortDirection] = useState('asc');

  // Batch delete states
  const [selectedStudents, setSelectedStudents] = useState([]);

  // Batch assign/dissolve states
  const [bulkAssigning, setBulkAssigning] = useState(false);
  const [bulkDissolving, setBulkDissolving] = useState(false);
  const [bulkDissolveDialogOpen, setBulkDissolveDialogOpen] = useState(false);

  // Export states
  const [exporting, setExporting] = useState(false);
  const [exportDialogOpen, setExportDialogOpen] = useState(false);

  // Delete dialog states
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [studentToDelete, setStudentToDelete] = useState(null);
  const [batchDeleteDialogOpen, setBatchDeleteDialogOpen] = useState(false);

  // Create dialog states
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [newStudentData, setNewStudentData] = useState({
    sus_vorn: '',
    sus_nachn: '',
    sus_kl: '',
    sus_geb: '',
    sus_str: '',
    sus_ort: ''
  });
  const [creating, setCreating] = useState(false);
  const [newStudentBildungsgang, setNewStudentBildungsgang] = useState('');

  // Vorauswahl beim Öffnen: der Bildungsgang aus der Kopfzeile. Ist dort keiner gewählt,
  // bleibt das Feld leer und muss bewusst gesetzt werden - es sei denn, man ist ohnehin
  // nur für einen zuständig; den würde das Backend sonst genauso von selbst nehmen.
  const openCreateDialog = () => {
    const eigenerEinziger = meine.length === 1 ? meine[0].id : '';
    setNewStudentBildungsgang(ansichtBildungsgang || eigenerEinziger);
    setCreateDialogOpen(true);
  };

  // iPad list dialog (click on "X iPad(s)" badge to see assigned iPads)
  const [ipadListDialogOpen, setIpadListDialogOpen] = useState(false);
  const [ipadListStudent, setIpadListStudent] = useState(null);
  const [ipadListData, setIpadListData] = useState([]);
  const [ipadListLoading, setIpadListLoading] = useState(false);

  // Load iPads for a student
  const loadStudentIPads = async (student) => {
    setIpadListLoading(true);
    setIpadListStudent(student);
    setIpadListDialogOpen(true);
    try {
      // Get all assignments for this student
      const assignmentsRes = await api.get('/assignments');
      const studentAssignments = assignmentsRes.data.filter(
        a => a.student_id === student.id && a.is_active
      );

      // Get iPad details for each assignment
      const ipadsRes = await api.get('/ipads');
      const studentIPads = studentAssignments.map(assignment => {
        const ipad = ipadsRes.data.find(i => i.id === assignment.ipad_id);
        return {
          ...ipad,
          assignment_id: assignment.id,
          assigned_at: assignment.assigned_at
        };
      }).filter(Boolean);

      setIpadListData(studentIPads);
    } catch (error) {
      toast.error('Fehler beim Laden der iPad-Liste');
    } finally {
      setIpadListLoading(false);
    }
  };

  // Dissolve single assignment from student view
  const dissolveAssignmentFromStudent = async (assignmentId) => {
    try {
      await api.delete(`/assignments/${assignmentId}`);
      toast.success('Zuordnung erfolgreich aufgelöst');
      // Reload iPad list
      if (ipadListStudent) {
        loadStudentIPads(ipadListStudent);
      }
      loadStudents();
      loadAvailableIPads();
      loadAssignments();
    } catch (error) {
      toast.error('Fehler beim Auflösen der Zuordnung');
    }
  };

  // Active assignments per student (for Vertragswarnung, IT-Nr-Filter, Batch-Auflösen)
  const getStudentAssignments = (studentId) =>
    assignments.filter(a => a.student_id === studentId && a.is_active);

  const getStudentWarningAssignments = (studentId) =>
    getStudentAssignments(studentId).filter(a => a.contract_warning && !a.warning_dismissed);

  // Filtered and sorted students
  const filteredStudents = students.filter(student => {
    const vornMatch = !studentVornameFilter ||
      student.sus_vorn?.toLowerCase().includes(studentVornameFilter.toLowerCase());
    const nachMatch = !studentNachnameFilter ||
      student.sus_nachn?.toLowerCase().includes(studentNachnameFilter.toLowerCase());
    const klMatch = !studentKlasseFilter ||
      student.sus_kl?.toLowerCase().includes(studentKlasseFilter.toLowerCase());
    const itnrMatch = !studentItnrFilter ||
      getStudentAssignments(student.id).some(a => a.itnr?.toLowerCase().includes(studentItnrFilter.toLowerCase()));
    let assignedMatch = true;
    if (assignedFilter === 'assigned') assignedMatch = student.assignment_count > 0;
    else if (assignedFilter === 'free') assignedMatch = !(student.assignment_count > 0) && !student.ipad_refused;
    else if (assignedFilter === 'refused') assignedMatch = !!student.ipad_refused;

    return vornMatch && nachMatch && klMatch && itnrMatch && assignedMatch;
  }).sort((a, b) => {
    if (!sortField) return 0;

    let aVal = a[sortField] || '';
    let bVal = b[sortField] || '';

    // Handle assigned status (boolean -> number for 1:n)
    if (sortField === 'assigned') {
      aVal = a.assignment_count || 0;
      bVal = b.assignment_count || 0;
    }

    // String comparison
    if (typeof aVal === 'string') {
      aVal = aVal.toLowerCase();
      bVal = bVal.toLowerCase();
    }

    if (sortDirection === 'asc') {
      return aVal > bVal ? 1 : aVal < bVal ? -1 : 0;
    } else {
      return aVal < bVal ? 1 : aVal > bVal ? -1 : 0;
    }
  });

  // Sort handler
  const handleSort = (field) => {
    if (sortField === field) {
      setSortDirection(sortDirection === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortDirection('asc');
    }
  };

  // Batch delete handlers
  const toggleStudentSelection = (studentId) => {
    setSelectedStudents(prev =>
      prev.includes(studentId)
        ? prev.filter(id => id !== studentId)
        : [...prev, studentId]
    );
  };

  const toggleAllStudents = () => {
    if (selectedStudents.length === filteredStudents.length) {
      setSelectedStudents([]);
    } else {
      setSelectedStudents(filteredStudents.map(student => student.id));
    }
  };

  const openBatchDeleteDialog = () => {
    if (selectedStudents.length === 0) return;
    setBatchDeleteDialogOpen(true);
  };

  const handleBatchDelete = async () => {
    setDeleting(true);
    let successCount = 0;
    let errorCount = 0;

    for (const studentId of selectedStudents) {
      try {
        await withRateLimitRetry(() => api.delete(`/students/${studentId}`));
        successCount++;
      } catch (error) {
        errorCount++;
        console.error(`Failed to delete student ${studentId}:`, error);
      }
      // Pace requests so a large batch doesn't trip the server's Rate-Limiting (nginx: 30 Anfragen/s).
      await sleep(BATCH_REQUEST_DELAY_MS);
    }

    setDeleting(false);
    setSelectedStudents([]);

    if (successCount > 0) {
      toast.success(`${successCount} Lernende erfolgreich gelöscht`);
      loadStudents();
    }
    if (errorCount > 0) {
      toast.error(`${errorCount} Lernende konnten nicht gelöscht werden`);
    }
  };

  const confirmBatchDeleteStudents = async () => {
    setBatchDeleteDialogOpen(false);
    await handleBatchDelete();
  };

  const handleCreateStudent = async () => {
    if (!newStudentData.sus_vorn || !newStudentData.sus_nachn) {
      toast.error('Vorname und Nachname sind Pflichtfelder');
      return;
    }
    if (!newStudentBildungsgang) {
      toast.error('Bitte einen Bildungsgang auswählen');
      return;
    }

    setCreating(true);
    try {
      await api.post('/students', { ...newStudentData, bildungsgang_id: newStudentBildungsgang });
      toast.success('Lernende erfolgreich angelegt!');
      setCreateDialogOpen(false);
      setNewStudentData({
        sus_vorn: '', sus_nachn: '', sus_kl: '',
        sus_geb: '', sus_str: '', sus_ort: ''
      });
      loadStudents();
    } catch (error) {
      console.error('Create student error:', error);
      toast.error(error.response?.data?.detail || 'Fehler beim Anlegen');
    } finally {
      setCreating(false);
    }
  };

  const loadStudents = async () => {
    setLoading(true);
    try {
      // Der Filter engt nur die Ansicht ein - die Rechte liegen im Backend und gelten
      // weiter. Ein fremder Bildungsgang liefert deshalb schlicht nichts.
      const response = await api.get('/students', {
        params: ansichtBildungsgang ? { bildungsgang_id: ansichtBildungsgang } : {}
      });
      setStudents(response.data || []);
    } catch (error) {
      console.error('Failed to load students:', error);
      toast.error('Fehler beim Laden der Lernenden');
      setStudents([]);
    } finally {
      setLoading(false);
    }
  };

  const loadAvailableIPads = async () => {
    try {
      const response = await api.get('/ipads/available-for-assignment');
      setAvailableIPads(response.data || []);
    } catch (error) {
      console.error('Failed to load available iPads:', error);
    }
  };

  const loadAssignments = async () => {
    try {
      const response = await api.get('/assignments');
      setAssignments(response.data || []);
    } catch (error) {
      console.error('Failed to load assignments:', error);
    }
  };

  useEffect(() => {
    loadAvailableIPads();
    loadAssignments();
  }, []);

  // Lädt die Liste beim Start und nach jedem Umschalten der Ansicht. Die Einengung
  // geschieht im Backend, damit die Rechte auch dann gelten, wenn jemand den Parameter
  // von Hand setzt. Alle anderen Stellen rufen loadStudents() auf und behalten dadurch
  // die aktuelle Ansicht bei.
  useEffect(() => {
    loadStudents();
    // Nach dem Umschalten ist ein Teil der markierten Schüler nicht mehr sichtbar -
    // sonst träfen Batch-Aktionen unsichtbare Einträge.
    setSelectedStudents([]);
  }, [ansichtBildungsgang]);

  // Drop selections that fall out of view when a filter changes, so batch
  // actions never silently apply to students that are no longer visible.
  useEffect(() => {
    setSelectedStudents(prev => {
      const filteredIds = new Set(filteredStudents.map(s => s.id));
      const next = prev.filter(id => filteredIds.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [studentVornameFilter, studentNachnameFilter, studentKlasseFilter, studentItnrFilter, assignedFilter]);

  const handleDismissWarning = async (student) => {
    const warningAssignments = getStudentWarningAssignments(student.id);
    if (warningAssignments.length === 0) return;

    // Double-click protection for warning dismissal
    const now = Date.now();
    if (!student._lastWarningClick || (now - student._lastWarningClick) > 2000) {
      student._lastWarningClick = now;
      toast.info(`Vertragswarnung für ${student.sus_vorn} ${student.sus_nachn} entfernen? Klicken Sie nochmal in 2 Sekunden um zu bestätigen.`);
      return;
    }

    try {
      await Promise.all(warningAssignments.map(a => api.post(`/assignments/${a.id}/dismiss-warning`)));
      toast.success('Vertragswarnung entfernt');
      await loadAssignments();
    } catch (error) {
      toast.error('Fehler beim Entfernen der Warnung');
      console.error('Warning dismissal error:', error);
    }
  };

  const handleDeleteStudent = (student) => {
    setStudentToDelete(student);
    setDeleteDialogOpen(true);
  };

  const confirmDeleteStudent = async () => {
    if (!studentToDelete) return;

    try {
      toast.info('Lösche Lernende und alle zugehörigen Daten...');

      const response = await api.delete(`/students/${studentToDelete.id}`);

      if (response && response.data) {
        const msg = response.data.message || 'Lernende gelöscht';
        const assignments = response.data.deleted_assignments || 0;
        const contracts = response.data.deleted_contracts || 0;
        toast.success(`${msg}. Gelöscht: ${assignments} Zuordnungen, ${contracts} Verträge`);
      } else {
        toast.success('Lernende erfolgreich gelöscht');
      }

      // Reload students list AND available iPads (freigegebene iPads!)
      await loadStudents();
      await loadAvailableIPads();
      await loadAssignments();

    } catch (error) {
      console.error('Delete student error:', error);
      toast.error(error.response?.data?.detail || 'Fehler beim Löschen');
    } finally {
      setDeleteDialogOpen(false);
      setStudentToDelete(null);
    }
  };

  const handleManualIPadAssignment = async (studentId, ipadId) => {
    if (!ipadId || ipadId === 'none') return;

    try {
      const response = await api.post('/assignments/manual', {
        student_id: studentId,
        ipad_id: ipadId
      });
      toast.success(response.data.message);
      // Reload both lists to update availability
      await loadStudents();
      await loadAvailableIPads();
      await loadAssignments();
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Zuordnung fehlgeschlagen');
    }
  };

  // Batch: iPads einem oder mehreren ausgewählten Schülern zuordnen
  // (belegt verfügbare iPads der Reihe nach, bis MAX_IPADS_PER_STUDENT=3 erreicht ist oder keine mehr frei sind)
  const handleBulkAssign = async () => {
    const targets = selectedStudents
      .map(id => students.find(s => s.id === id))
      .filter(s => s && (s.assignment_count || 0) < 3);

    if (targets.length === 0) {
      toast.error('Keine auswählbaren Lernenden (Limit von 3 iPads bereits erreicht)');
      return;
    }

    setBulkAssigning(true);
    let pool = [...availableIPads];
    let successCount = 0;
    let noIpadCount = 0;
    let rateLimitedCount = 0;
    let otherErrorCount = 0;

    for (const student of targets) {
      if (pool.length === 0) {
        noIpadCount++;
        continue;
      }
      const ipad = pool.shift();
      try {
        await withRateLimitRetry(() =>
          api.post('/assignments/manual', { student_id: student.id, ipad_id: ipad.id })
        );
        successCount++;
      } catch (error) {
        if (isRateLimitError(error)) {
          rateLimitedCount++;
        } else {
          otherErrorCount++;
        }
        console.error(`Failed to assign iPad to student ${student.id}:`, error);
      }
      // Pace requests so a large batch doesn't trip the server's Rate-Limiting (nginx: 30 Anfragen/s).
      await sleep(BATCH_REQUEST_DELAY_MS);
    }

    setBulkAssigning(false);
    setSelectedStudents([]);

    if (successCount > 0) {
      toast.success(`${successCount} iPad(s) zugeordnet`);
    }
    if (noIpadCount > 0) {
      toast.warning(`${noIpadCount} Lernende konnten nicht bedient werden (keine freien iPads mehr)`);
    }
    if (rateLimitedCount > 0) {
      toast.error(`${rateLimitedCount} Zuordnung(en) wegen Server-Auslastung fehlgeschlagen - bitte in kleineren Gruppen erneut versuchen`);
    }
    if (otherErrorCount > 0) {
      toast.error(`${otherErrorCount} Zuordnung(en) fehlgeschlagen`);
    }

    await loadStudents();
    await loadAvailableIPads();
    await loadAssignments();
  };

  // Batch: alle aktiven Zuordnungen der ausgewählten Schüler auflösen
  // (deckt u.a. klassenweise Auflösung ab: Klasse filtern -> alle auswählen -> auflösen)
  const handleBulkDissolve = async () => {
    const assignmentsToDissolve = assignments.filter(
      a => a.is_active && selectedStudents.includes(a.student_id)
    );

    if (assignmentsToDissolve.length === 0) {
      toast.error('Keine Zuordnungen bei den ausgewählten Lernenden vorhanden');
      return;
    }

    setBulkDissolving(true);
    let successCount = 0;
    let rateLimitedCount = 0;
    let otherErrorCount = 0;

    for (const assignment of assignmentsToDissolve) {
      try {
        await withRateLimitRetry(() => api.delete(`/assignments/${assignment.id}`));
        successCount++;
      } catch (error) {
        if (isRateLimitError(error)) {
          rateLimitedCount++;
        } else {
          otherErrorCount++;
        }
        console.error(`Failed to dissolve assignment ${assignment.id}:`, error);
      }
      await sleep(BATCH_REQUEST_DELAY_MS);
    }

    setBulkDissolving(false);
    setSelectedStudents([]);

    if (successCount > 0) {
      toast.success(`${successCount} Zuordnung(en) aufgelöst`);
    }
    if (rateLimitedCount > 0) {
      toast.error(`${rateLimitedCount} Auflösung(en) wegen Server-Auslastung fehlgeschlagen - bitte in kleineren Gruppen erneut versuchen`);
    }
    if (otherErrorCount > 0) {
      toast.error(`${otherErrorCount} Zuordnung(en) konnten nicht aufgelöst werden`);
    }

    await loadStudents();
    await loadAvailableIPads();
    await loadAssignments();
  };

  const confirmBulkDissolve = async () => {
    setBulkDissolveDialogOpen(false);
    await handleBulkDissolve();
  };

  // Export: berücksichtigt aktive Filter (Vorname/Nachname/Klasse/ITNr) + Zuordnungs-Toggle
  const handleExport = async (columns) => {
    setExporting(true);
    try {
      const params = new URLSearchParams();
      if (studentVornameFilter) params.append('sus_vorn', studentVornameFilter);
      if (studentNachnameFilter) params.append('sus_nachn', studentNachnameFilter);
      if (studentKlasseFilter) params.append('sus_kl', studentKlasseFilter);
      if (studentItnrFilter) params.append('itnr', studentItnrFilter);
      if (columns && columns.length > 0) params.append('columns', columns.join(','));
      // Der Export folgt der Ansicht: wer auf einen Bildungsgang eingeengt hat, will
      // nicht stillschweigend alles in der Datei vorfinden.
      if (ansichtBildungsgang) params.append('bildungsgang_id', ansichtBildungsgang);

      let url;
      if (assignedFilter === 'assigned') {
        url = `/assignments/export?${params.toString()}`;
      } else {
        const groupByFilter = { free: 'unassigned_students', refused: 'refused_students', all: 'assigned_students' };
        params.append('group', groupByFilter[assignedFilter] || 'assigned_students');
        url = `/exports/inventory?${params.toString()}`;
      }

      const response = await api.get(url, { responseType: 'blob' });
      const blob = new Blob([response.data], {
        type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      });
      downloadBlob(blob, 'schueler_export.xlsx');

      toast.success('Export erfolgreich');
    } catch (error) {
      toast.error('Fehler beim Export');
      console.error('Export error:', error);
    } finally {
      setExporting(false);
    }
  };

  const handleColumnsConfirmed = (columns) => {
    setExportDialogOpen(false);
    handleExport(columns);
  };

  return (

    <div className="space-y-6">
      <Card className="shadow-lg">
        <CardHeader>
          <div className="flex items-center justify-between flex-wrap gap-3">
            <CardTitle className="flex items-center gap-2">
              <Users className="h-5 w-5" />
              Lernende verwalten ({anzahl(filteredStudents.length, students.length)})
            </CardTitle>
            <div className="flex items-center gap-2">
              <Button onClick={openCreateDialog} className="flex items-center gap-2">
                <Plus className="h-4 w-4" />
                Lernende anlegen
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {/* Filter Section */}
          <div className="mb-4 p-4 bg-gray-50 rounded-lg space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <div>
                <Label htmlFor="student-vorname-filter">Vorname filtern</Label>
                <Input
                  id="student-vorname-filter"
                  placeholder="z.B. Max"
                  value={studentVornameFilter}
                  onChange={(e) => setStudentVornameFilter(e.target.value)}
                />
              </div>
              <div>
                <Label htmlFor="student-nachname-filter">Nachname filtern</Label>
                <Input
                  id="student-nachname-filter"
                  placeholder="z.B. Müller"
                  value={studentNachnameFilter}
                  onChange={(e) => setStudentNachnameFilter(e.target.value)}
                />
              </div>
              <div>
                <Label htmlFor="student-klasse-filter">Klasse filtern</Label>
                <Input
                  id="student-klasse-filter"
                  placeholder="z.B. 10a"
                  value={studentKlasseFilter}
                  onChange={(e) => setStudentKlasseFilter(e.target.value)}
                />
              </div>
              <div>
                <Label htmlFor="student-itnr-filter">IT-Nr filtern</Label>
                <Input
                  id="student-itnr-filter"
                  placeholder="z.B. IT-001"
                  value={studentItnrFilter}
                  onChange={(e) => setStudentItnrFilter(e.target.value)}
                />
              </div>
            </div>

            {/* Zuordnungs-Toggle */}
            <div className="flex flex-wrap items-center gap-2">
              <Label className="text-sm font-medium mr-2">Anzeigen:</Label>
              <Button
                size="sm"
                variant={assignedFilter === 'all' ? 'default' : 'outline'}
                onClick={() => setAssignedFilter('all')}
                data-testid="assigned-filter-all"
              >
                Alle ({students.length})
              </Button>
              <Button
                size="sm"
                variant={assignedFilter === 'assigned' ? 'default' : 'outline'}
                onClick={() => setAssignedFilter('assigned')}
                data-testid="assigned-filter-assigned"
              >
                Zugeordnet ({students.filter(s => s.assignment_count > 0).length})
              </Button>
              <Button
                size="sm"
                variant={assignedFilter === 'free' ? 'default' : 'outline'}
                onClick={() => setAssignedFilter('free')}
                data-testid="assigned-filter-free"
              >
                Nicht zugeordnet ({students.filter(s => !(s.assignment_count > 0) && !s.ipad_refused).length})
              </Button>
              <Button
                size="sm"
                variant={assignedFilter === 'refused' ? 'default' : 'outline'}
                onClick={() => setAssignedFilter('refused')}
                className={assignedFilter === 'refused' ? 'bg-orange-600 hover:bg-orange-700' : ''}
                data-testid="assigned-filter-refused"
              >
                Verweigert ({students.filter(s => s.ipad_refused).length})
              </Button>
            </div>

            {/* Action Buttons */}
            <div className="flex gap-2 flex-wrap">
              {(studentVornameFilter || studentNachnameFilter || studentKlasseFilter || studentItnrFilter || assignedFilter !== 'all') && (
                <Button
                  onClick={() => {
                    setStudentVornameFilter('');
                    setStudentNachnameFilter('');
                    setStudentKlasseFilter('');
                    setStudentItnrFilter('');
                    setAssignedFilter('all');
                  }}
                  variant="outline"
                >
                  Filter zurücksetzen
                </Button>
              )}
              <Button
                onClick={() => setExportDialogOpen(true)}
                disabled={exporting}
                variant="outline"
                className="ml-auto"
              >
                <Download className="h-4 w-4 mr-2" />
                {exporting ? 'Exportiere...' : 'Exportieren'}
              </Button>
            </div>
          </div>

          {/* Batch Action Buttons */}
          {selectedStudents.length > 0 && (
            <div className="mb-4 flex flex-wrap gap-2">
              <Button
                onClick={handleBulkAssign}
                disabled={bulkAssigning}
                className="bg-gradient-to-r from-ipad-teal to-ipad-blue hover:from-ipad-blue hover:to-ipad-dark-blue"
              >
                <Tablet className="h-4 w-4 mr-2" />
                {bulkAssigning ? 'Ordne zu...' : `${selectedStudents.length} iPads zuordnen`}
              </Button>
              <Button
                onClick={() => setBulkDissolveDialogOpen(true)}
                disabled={bulkDissolving}
                variant="outline"
              >
                <X className="h-4 w-4 mr-2" />
                {bulkDissolving ? 'Löse auf...' : 'Zuordnung auflösen'}
              </Button>
              <Button
                onClick={openBatchDeleteDialog}
                variant="destructive"
                disabled={deleting}
              >
                {deleting ? 'Lösche...' : `${selectedStudents.length} Lernende löschen`}
              </Button>
            </div>
          )}

          {loading ? (
            <div className="text-center py-8">Lade Lernende...</div>
          ) : students.length === 0 ? (
            <div className="text-center py-8 text-gray-500">
              {ansichtBildungsgang
                  ? 'In diesem Bildungsgang sind keine Lernenden erfasst.'
                  : 'Keine Lernenden vorhanden. Laden Sie zuerst eine Excel-Datei hoch.'}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-12">
                      <Checkbox
                        checked={selectedStudents.length === filteredStudents.length && filteredStudents.length > 0}
                        onCheckedChange={toggleAllStudents}
                      />
                    </TableHead>
                    <TableHead
                      className="cursor-pointer hover:bg-gray-50"
                      onClick={() => handleSort('sus_nachn')}
                    >
                      <div className="flex items-center gap-1">
                        Name
                        {sortField === 'sus_nachn' && (
                          sortDirection === 'asc' ? <ArrowUp className="h-4 w-4" /> : <ArrowDown className="h-4 w-4" />
                        )}
                      </div>
                    </TableHead>
                    <TableHead
                      className="cursor-pointer hover:bg-gray-50"
                      onClick={() => handleSort('sus_kl')}
                    >
                      <div className="flex items-center gap-1">
                        Klasse
                        {sortField === 'sus_kl' && (
                          sortDirection === 'asc' ? <ArrowUp className="h-4 w-4" /> : <ArrowDown className="h-4 w-4" />
                        )}
                      </div>
                    </TableHead>
                    <TableHead
                      className="cursor-pointer hover:bg-gray-50"
                      onClick={() => handleSort('assigned')}
                    >
                      <div className="flex items-center gap-1">
                        iPad-Status
                        {sortField === 'assigned' && (
                          sortDirection === 'asc' ? <ArrowUp className="h-4 w-4" /> : <ArrowDown className="h-4 w-4" />
                        )}
                      </div>
                    </TableHead>
                    <TableHead
                      className="cursor-pointer hover:bg-gray-50"
                      onClick={() => handleSort('created_at')}
                    >
                      <div className="flex items-center gap-1">
                        Erstellt am
                        {sortField === 'created_at' && (
                          sortDirection === 'asc' ? <ArrowUp className="h-4 w-4" /> : <ArrowDown className="h-4 w-4" />
                        )}
                      </div>
                    </TableHead>
                    <TableHead>Aktionen</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredStudents.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={6} className="text-center py-8 text-gray-500">
                        Keine Lernenden entsprechen den aktuellen Filtern.
                      </TableCell>
                    </TableRow>
                  )}
                  {filteredStudents.map((student) => (
                    <TableRow key={student.id} className="hover:bg-gray-50">
                      <TableCell>
                        <Checkbox
                          checked={selectedStudents.includes(student.id)}
                          onCheckedChange={() => toggleStudentSelection(student.id)}
                        />
                      </TableCell>
                      <TableCell className="font-medium">
                        <div className="flex items-center gap-2">
                          {getStudentWarningAssignments(student.id).length > 0 && (
                            <AlertTriangle
                              className="h-4 w-4 text-orange-500 cursor-pointer hover:text-orange-700 flex-shrink-0"
                              title="Vertragsvalidierung fehlgeschlagen - Doppelklick zum Entfernen"
                              onClick={() => handleDismissWarning(student)}
                            />
                          )}
                          <button
                            onClick={() => setSelectedStudentId(student.id)}
                            className="text-blue-600 hover:text-blue-800 hover:underline text-left"
                          >
                            {student.sus_vorn} {student.sus_nachn}
                          </button>
                        </div>
                      </TableCell>
                      <TableCell>
                        <button
                          onClick={() => setSelectedStudentId(student.id)}
                          className="text-blue-600 hover:text-blue-800 hover:underline"
                        >
                          {student.sus_kl || 'N/A'}
                        </button>
                      </TableCell>
                      <TableCell>
                        <Badge
                          className={`${(student.assignment_count && student.assignment_count > 0)
                            ? 'bg-green-100 text-green-800 cursor-pointer hover:bg-green-200'
                            : student.ipad_refused
                              ? 'bg-orange-100 text-orange-800'
                              : 'bg-gray-100 text-gray-800'} transition-colors`}
                          onClick={() => student.assignment_count > 0 && loadStudentIPads(student)}
                          title={student.assignment_count > 0 ? 'Klicken um zugewiesene iPads anzuzeigen' : ''}
                        >
                          {student.assignment_count > 0
                            ? `${student.assignment_count} iPad(s)`
                            : student.ipad_refused ? 'Verweigert' : 'Ohne iPad'}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        {student.created_at ? new Date(student.created_at).toLocaleDateString('de-DE') : 'N/A'}
                      </TableCell>
                      <TableCell>
                        <div className="flex gap-2">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => setSelectedStudentId(student.id)}
                            title="Details anzeigen"
                            className="hover:bg-blue-50"
                          >
                            <Eye className="h-4 w-4" />
                          </Button>
                          {/* Schüler kann bis zu 3 iPads haben */}
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => {
                              setSearchDialogStudentId(student.id);
                              setSearchDialogOpen(true);
                              setIpadSearchQuery('');
                            }}
                            disabled={student.assignment_count >= 3}
                            title={student.assignment_count >= 3 ? 'Maximum von 3 iPads erreicht' : 'Weiteres iPad zuordnen'}
                          >
                            {student.assignment_count >= 3 ? 'Limit erreicht' : 'iPad zuordnen'}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleDeleteStudent(student)}
                            title="Lernende löschen (inkl. aller Daten, iPad wird freigegeben)"
                            className="hover:bg-red-50 hover:text-red-600"
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Create Student Dialog */}
      <AlertDialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
        <AlertDialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <AlertDialogHeader>
            <AlertDialogTitle>Lernende anlegen</AlertDialogTitle>
            <AlertDialogDescription>
              Geben Sie die Daten der neuen lernenden Person ein. Pflichtfelder sind markiert mit *.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="grid gap-4 py-4">
            <div className="grid gap-2">
              <Label htmlFor="sus_bildungsgang">Bildungsgang *</Label>
              {!bildungsgaengeLaden && auswaehlbar.length === 0 ? (
                <p className="text-sm text-red-700 bg-red-50 border-l-4 border-red-400 p-3 rounded">
                  Sie sind derzeit für keinen Bildungsgang zuständig und können deshalb nichts anlegen.
                  Bitte an die Administration wenden.
                </p>
              ) : (
                <select
                  id="sus_bildungsgang"
                  value={newStudentBildungsgang}
                  onChange={(e) => setNewStudentBildungsgang(e.target.value)}
                  className="w-full p-2 border rounded-md"
                >
                  <option value="">— bitte wählen —</option>
                  {auswaehlbar.map((b) => (
                    <option key={b.id} value={b.id}>
                      {b.name}
                    </option>
                  ))}
                </select>
              )}
              {!newStudentBildungsgang && auswaehlbar.length > 0 && (
                <p className="text-xs text-amber-700">
                  Die Auswahl des Bildungsgangs ist verpflichtend – erst dann lässt sich die Person anlegen.
                </p>
              )}
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label htmlFor="sus_vorn">Vorname *</Label>
                <Input
                  id="sus_vorn"
                  placeholder="Max"
                  value={newStudentData.sus_vorn}
                  onChange={(e) => setNewStudentData({...newStudentData, sus_vorn: e.target.value})}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="sus_nachn">Nachname *</Label>
                <Input
                  id="sus_nachn"
                  placeholder="Mustermann"
                  value={newStudentData.sus_nachn}
                  onChange={(e) => setNewStudentData({...newStudentData, sus_nachn: e.target.value})}
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label htmlFor="sus_kl">Klasse</Label>
                <Input
                  id="sus_kl"
                  placeholder="z.B. 10a"
                  value={newStudentData.sus_kl}
                  onChange={(e) => setNewStudentData({...newStudentData, sus_kl: e.target.value})}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="sus_geb">Geburtsdatum</Label>
                <Input
                  id="sus_geb"
                  placeholder="TT.MM.JJJJ"
                  value={newStudentData.sus_geb}
                  onChange={(e) => setNewStudentData({...newStudentData, sus_geb: e.target.value})}
                />
              </div>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="sus_str">Straße</Label>
              <Input
                id="sus_str"
                placeholder="Musterstraße 123"
                value={newStudentData.sus_str}
                onChange={(e) => setNewStudentData({...newStudentData, sus_str: e.target.value})}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="sus_ort">Ort</Label>
              <Input
                id="sus_ort"
                placeholder="12345 Musterstadt"
                value={newStudentData.sus_ort}
                onChange={(e) => setNewStudentData({...newStudentData, sus_ort: e.target.value})}
              />
            </div>
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel>Abbrechen</AlertDialogCancel>
            <AlertDialogAction
              onClick={handleCreateStudent}
              disabled={creating || !newStudentData.sus_vorn || !newStudentData.sus_nachn || !newStudentBildungsgang}
            >
              {creating ? 'Erstelle...' : 'Anlegen'}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete Student Confirmation Dialog */}
      <AlertDialog open={deleteDialogOpen} onOpenChange={setDeleteDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Lernende löschen?</AlertDialogTitle>
            <AlertDialogDescription>
              Möchten Sie wirklich <strong>{studentToDelete?.sus_vorn} {studentToDelete?.sus_nachn}</strong> löschen?
              <br /><br />
              <strong>Dies löscht:</strong>
              <ul className="list-disc list-inside mt-2">
                <li>Die lernende Person permanent</li>
                <li>Alle Zuordnungs-Historie</li>
                <li>Alle zugehörigen Verträge</li>
                <li>Gibt zugeordnetes iPad frei</li>
              </ul>
              <br />
              Diese Aktion kann nicht rückgängig gemacht werden.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Abbrechen</AlertDialogCancel>
            <AlertDialogAction onClick={confirmDeleteStudent} className="bg-red-600 hover:bg-red-700">
              Lernende löschen
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Batch Delete Students Confirmation Dialog */}
      <AlertDialog open={batchDeleteDialogOpen} onOpenChange={setBatchDeleteDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{selectedStudents.length} Lernende löschen?</AlertDialogTitle>
            <AlertDialogDescription>
              Möchten Sie wirklich <strong>{selectedStudents.length} Lernende</strong> löschen?
              <br /><br />
              <strong>Für jede lernende Person wird gelöscht:</strong>
              <ul className="list-disc list-inside mt-2">
                <li>Alle Zuordnungen</li>
                <li>Alle Verträge</li>
                <li>Komplette Historie</li>
                <li>iPads werden freigegeben</li>
              </ul>
              <br />
              Diese Aktion kann nicht rückgängig gemacht werden.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Abbrechen</AlertDialogCancel>
            <AlertDialogAction onClick={confirmBatchDeleteStudents} className="bg-red-600 hover:bg-red-700">
              {selectedStudents.length} Lernende löschen
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Batch Dissolve Confirmation Dialog */}
      <AlertDialog open={bulkDissolveDialogOpen} onOpenChange={setBulkDissolveDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Zuordnungen auflösen?</AlertDialogTitle>
            <AlertDialogDescription>
              Möchten Sie wirklich alle aktiven iPad-Zuordnungen der <strong>{selectedStudents.length} ausgewählten Lernenden</strong> auflösen?
              <br /><br />
              Die betroffenen iPads werden wieder als verfügbar markiert. Diese Aktion kann nicht rückgängig gemacht werden.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Abbrechen</AlertDialogCancel>
            <AlertDialogAction onClick={confirmBulkDissolve} className="bg-red-600 hover:bg-red-700">
              Zuordnungen auflösen
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Export-Spalten-Auswahl Dialog */}
      <ExportColumnsDialog
        open={exportDialogOpen}
        onOpenChange={setExportDialogOpen}
        onConfirm={handleColumnsConfirmed}
        title="Spalten für den Export der Lernenden wählen"
      />

      {/* iPad Search Dialog */}
      <AlertDialog open={searchDialogOpen} onOpenChange={setSearchDialogOpen}>
        <AlertDialogContent className="max-w-2xl max-h-[80vh] flex flex-col">
          <AlertDialogHeader>
            <AlertDialogTitle>iPad zuordnen</AlertDialogTitle>
            <AlertDialogDescription>
              Wählen Sie ein iPad für die Zuordnung aus.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="py-4 flex-1 overflow-hidden flex flex-col">
            <Input
              placeholder="iPad suchen (ITNr)..."
              value={ipadSearchQuery}
              onChange={(e) => setIpadSearchQuery(e.target.value)}
              className="mb-4"
              autoFocus
            />
            <div className="flex-1 overflow-y-auto border rounded-md">
              {availableIPads
                .filter(ipad =>
                  !ipadSearchQuery ||
                  ipad.itnr.toLowerCase().includes(ipadSearchQuery.toLowerCase())
                )
                .map((ipad) => (
                  <div
                    key={ipad.id}
                    className="px-4 py-3 cursor-pointer hover:bg-gray-100 border-b last:border-b-0"
                    onClick={() => {
                      handleManualIPadAssignment(searchDialogStudentId, ipad.id);
                      setSearchDialogOpen(false);
                      setIpadSearchQuery('');
                    }}
                  >
                    <div className="font-medium flex items-center gap-2">
                      {ipad.itnr}
                    </div>
                    <div className="text-sm text-gray-500">Status: {ipad.status}</div>
                  </div>
                ))}
              {availableIPads.filter(ipad =>
                !ipadSearchQuery ||
                ipad.itnr.toLowerCase().includes(ipadSearchQuery.toLowerCase())
              ).length === 0 && (
                <div className="px-4 py-8 text-center text-gray-500">
                  Keine iPads gefunden
                </div>
              )}
            </div>
          </div>
          <AlertDialogFooter className="mt-4">
            <AlertDialogCancel onClick={() => setIpadSearchQuery('')}>Abbrechen</AlertDialogCancel>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* iPad List Dialog - Shows assigned iPads when clicking "X iPad(s)" badge */}
      <AlertDialog open={ipadListDialogOpen} onOpenChange={setIpadListDialogOpen}>
        <AlertDialogContent className="max-w-lg">
          <AlertDialogHeader>
            <AlertDialogTitle>
              iPads von {ipadListStudent?.sus_vorn} {ipadListStudent?.sus_nachn}
            </AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div>
                {ipadListLoading ? (
                  <div className="py-4 text-center">Lade iPad-Liste...</div>
                ) : ipadListData.length > 0 ? (
                  <div className="space-y-3 mt-4">
                    {ipadListData.map((ipad, index) => (
                      <div key={ipad.id} className="bg-gray-50 p-4 rounded-lg">
                        <div className="flex justify-between items-start">
                          <div className="space-y-1">
                            <div className="font-medium text-gray-900">
                              iPad {index + 1}: {ipad.itnr}
                            </div>
                            <div className="text-sm text-gray-600">
                              SNr: {ipad.snr}
                            </div>
                            <div className="text-sm text-gray-600">
                              Typ: {ipad.typ || 'N/A'}
                            </div>
                            <div className="text-sm text-gray-600">
                              Zugewiesen am: {ipad.assigned_at
                                ? new Date(ipad.assigned_at).toLocaleDateString('de-DE')
                                : 'N/A'}
                            </div>
                          </div>
                          <Button
                            variant="outline"
                            size="sm"
                            className="hover:bg-red-50 hover:text-red-600 hover:border-red-300"
                            onClick={() => dissolveAssignmentFromStudent(ipad.assignment_id)}
                            title="Diese Zuordnung auflösen"
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                      </div>
                    ))}
                    <div className="text-xs text-gray-500 text-center mt-2">
                      {ipadListData.length} von max. 3 iPads zugewiesen
                    </div>
                  </div>
                ) : (
                  <div className="py-4 text-center text-gray-500">
                    Keine iPads zugewiesen
                  </div>
                )}
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel onClick={() => {
              setIpadListDialogOpen(false);
              setIpadListData([]);
              setIpadListStudent(null);
            }}>
              Schließen
            </AlertDialogCancel>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Student Detail Viewer Modal */}
      {selectedStudentId && (
        <StudentDetailViewer
          studentId={selectedStudentId}
          onClose={() => setSelectedStudentId(null)}
          onUpdate={loadStudents}
        />
      )}
    </div>
  );
};



export default StudentsManagement;
