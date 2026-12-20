declare module 'plotly.js-dist-min' {
  export interface PlotlyHTMLElement extends HTMLElement {
    data: unknown[];
    layout: Record<string, unknown>;
  }
  const Plotly: {
    newPlot: (
      root: HTMLElement,
      data: Record<string, unknown>[],
      layout?: Record<string, unknown>,
      config?: Record<string, unknown>
    ) => Promise<PlotlyHTMLElement>;
    react: (
      root: HTMLElement,
      data: Record<string, unknown>[],
      layout?: Record<string, unknown>,
      config?: Record<string, unknown>
    ) => Promise<PlotlyHTMLElement>;
    purge: (root: HTMLElement) => void;
    Plots: {
      resize: (root: HTMLElement) => void;
    };
  };
  export default Plotly;
}
