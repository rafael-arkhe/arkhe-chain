'use client';
import { create } from 'zustand';

export type GovTab =
  | 'overview'
  | 'cases'
  | 'queue'
  | 'execution'
  | 'policies'
  | 'evidence'
  | 'connectors'
  | 'pilot'
  | 'verify';

type UiState = {
  search: string;
  setSearch: (search: string) => void;
  govTab: GovTab;
  govResetNonce: number;
  setGovTab: (tab: GovTab) => void;
  selectGovTabFromSidebar: (tab: GovTab) => void;
};

export const useUi = create<UiState>(set => ({
  search: '',
  setSearch: search => set({ search }),
  govTab: 'overview',
  govResetNonce: 0,
  setGovTab: govTab => set({ govTab }),
  selectGovTabFromSidebar: govTab =>
    set(state => ({ govTab, govResetNonce: state.govResetNonce + 1 })),
}));
