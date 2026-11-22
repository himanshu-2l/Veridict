import React, { useMemo, useState } from 'react';
import ReactFlow, {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  type Edge,
  type Node,
  type NodeProps,
} from 'reactflow';
import 'reactflow/dist/style.css';
import { Cpu, Database, Fingerprint, Globe, ShieldAlert } from 'lucide-react';
import clsx from 'clsx';
import type { Finding, PatchApplyResult, ScanResult } from '../api';
import { FindingDrawer } from '../components/FindingDrawer';

interface DataFlowViewProps {
  scan: ScanResult;
  onPatchApplied: (res: PatchApplyResult) => void;
}

interface CustomNodeData {
  label: string;
  nodeType: 'source' | 'data_element' | 'service' | 'sink';
  piiTypes: string[];
  findingCount: number;
}

const COLUMN_X: Record<string, number> = {
  source: 40,
  data_element: 320,
  service: 600,
  sink: 880,
};

const TYPE_META: Record<
  CustomNodeData['nodeType'],
  { title: string; Icon: React.ComponentType<{ className?: string }> }
> = {
  source: { title: 'Data Source', Icon: Globe },
  data_element: { title: 'Personal Data', Icon: Fingerprint },
  service: { title: 'Processing Service', Icon: Cpu },
  sink: { title: 'Storage / Sink', Icon: Database },
};

const DataFlowNodeCard: React.FC<NodeProps<CustomNodeData>> = ({ data }) => {
  const meta = TYPE_META[data.nodeType] || TYPE_META.service;
  const Icon = meta.Icon;
  const hasViolation = data.findingCount > 0;

  return (
    <div
      className={clsx(
        'w-[220px] bg-white rounded-md border px-3.5 py-2.5 text-left transition-colors',
        hasViolation ? 'border-[#FECACA]' : 'border-[#E4E4E7]'
      )}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!w-2 !h-2 !bg-[#94A3B8] !border-white"
      />
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-[#71717A]">
          <Icon className="w-3 h-3 text-[#52525B]" />
          <span>{meta.title}</span>
        </div>
        {hasViolation && (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA] font-mono text-[10px] font-semibold tabular-nums">
            <ShieldAlert className="w-2.5 h-2.5" />
            {data.findingCount}
          </span>
        )}
      </div>
      <div className="mt-1 text-xs font-semibold text-[#09090B] truncate">{data.label}</div>
      {data.piiTypes.length > 0 && (
        <div className="mt-1.5 flex flex-wrap gap-1">
          {data.piiTypes.slice(0, 3).map((t) => (
            <span
              key={t}
              className="px-1.5 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] font-mono text-[9px] text-[#52525B]"
            >
              {t}
            </span>
          ))}
        </div>
      )}
      <Handle
        type="source"
        position={Position.Right}
        className="!w-2 !h-2 !bg-[#94A3B8] !border-white"
      />
    </div>
  );
};

const NODE_TYPES = { dpdpNode: DataFlowNodeCard };

export const DataFlowView: React.FC<DataFlowViewProps> = ({ scan, onPatchApplied }) => {
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const findingById = useMemo(() => {
    const map = new Map<string, Finding>();
    for (const f of scan.findings) {
      map.set(f.id, f);
    }
    return map;
  }, [scan.findings]);

  const rfNodes: Node<CustomNodeData>[] = useMemo(() => {
    const columnIndices: Record<string, number> = {
      source: 0,
      data_element: 0,
      service: 0,
      sink: 0,
    };

    return scan.graph.nodes.map((n) => {
      const col = n.node_type in COLUMN_X ? n.node_type : 'service';
      const row = columnIndices[col] || 0;
      columnIndices[col] = row + 1;

      return {
        id: n.id,
        type: 'dpdpNode',
        position: {
          x: COLUMN_X[col],
          y: 36 + row * 124,
        },
        data: {
          label: n.label,
          nodeType: col,
          piiTypes: n.pii_types || [],
          findingCount: n.finding_ids.length,
        },
      };
    });
  }, [scan.graph.nodes]);

  const rfEdges: Edge[] = useMemo(() => {
    return scan.graph.edges.map((e) => {
      const violating = !e.compliant;
      const badgeLabel = violating && e.act_section ? `${e.act_section.replace('Section ', 'S.')}` : '';
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        label: badgeLabel ? `${e.label} (${badgeLabel})` : e.label,
        animated: violating,
        style: {
          stroke: violating ? '#DC2626' : '#94A3B8',
          strokeWidth: violating ? 2 : 1.5,
          strokeDasharray: violating ? '5 4' : undefined,
          cursor: violating ? 'pointer' : 'default',
        },
        interactionWidth: 20,
        labelStyle: {
          fontSize: 10,
          fontFamily: 'JetBrains Mono, monospace',
          fill: violating ? '#B91C1C' : '#52525B',
          fontWeight: violating ? 600 : 400,
        },
        labelBgStyle: {
          fill: violating ? '#FEF2F2' : '#FFFFFF',
          fillOpacity: 0.95,
          stroke: violating ? '#FECACA' : '#E4E4E7',
          strokeWidth: 1,
        },
        labelBgPadding: [6, 3] as [number, number],
        labelBgBorderRadius: 4,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: violating ? '#DC2626' : '#94A3B8',
        },
        data: { findingId: e.finding_id },
      };
    });
  }, [scan.graph.edges]);

  const handleNodeClick = (_: React.MouseEvent, node: Node) => {
    const graphNode = scan.graph.nodes.find((gn) => gn.id === node.id);
    if (!graphNode || graphNode.finding_ids.length === 0) return;
    const found = findingById.get(graphNode.finding_ids[0]);
    if (found) setSelectedFinding(found);
  };

  const handleEdgeClick = (_: React.MouseEvent, edge: Edge) => {
    const fid = (edge.data as { findingId?: string | null })?.findingId;
    if (!fid) return;
    const found = findingById.get(fid);
    if (found) setSelectedFinding(found);
  };

  const violatingCount = scan.graph.edges.filter((e) => !e.compliant).length;

  return (
    <div className="space-y-4">
      {/* Header Bar */}
      <div className="bg-white border border-[#E4E4E7] rounded-md px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-[#09090B]">
            Source-to-Sink Personal Data Flow Graph
          </h2>
          <p className="text-xs text-[#71717A]">
            Click any dashed red edge or flagged node to inspect exact source code evidence and apply a patch.
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs font-mono tabular-nums">
          <span className="inline-flex items-center gap-1.5 text-[#52525B]">
            <span className="w-4 h-0.5 bg-[#94A3B8]" /> Compliant Flow
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#B91C1C] font-semibold">
            <span className="w-4 border-t-2 border-dashed border-[#DC2626]" /> {violatingCount} Violating Flows
          </span>
        </div>
      </div>

      {/* Swimlane Column Legend */}
      <div className="grid grid-cols-4 gap-3 text-[11px] font-mono uppercase tracking-wider text-[#52525B] px-2">
        <div>1. Data Sources</div>
        <div>2. Personal Data Elements</div>
        <div>3. Processing Services</div>
        <div>4. Storage &amp; External Sinks</div>
      </div>

      {/* React Flow Canvas */}
      <div className="h-[620px] bg-white border border-[#E4E4E7] rounded-md overflow-hidden">
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          nodeTypes={NODE_TYPES}
          onNodeClick={handleNodeClick}
          onEdgeClick={handleEdgeClick}
          fitView
          fitViewOptions={{ padding: 0.15 }}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#E4E4E7" gap={18} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>

      <FindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onPatchApplied={onPatchApplied}
      />
    </div>
  );
};
