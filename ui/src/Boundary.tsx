import { Component, type ErrorInfo, type ReactNode } from "react";

/** Catches a crash in a screen and says what it was.
 *
 *  Without this, one bad render blanks the whole page: React unmounts
 *  the tree and leaves nothing behind, so a mistake in one screen
 *  looks like the product is broken rather than that screen. The rest
 *  of the panel keeps working, and the message is specific enough to
 *  act on instead of "something went wrong".
 */
export class Boundary extends Component<
  { children: ReactNode; where: string },
  { err: Error | null }
> {
  state = { err: null as Error | null };

  static getDerivedStateFromError(err: Error) { return { err }; }

  componentDidCatch(err: Error, info: ErrorInfo) {
    console.error("[rpm] screen crashed:", this.props.where, err, info.componentStack);
  }

  componentDidUpdate(prev: { where: string }) {
    // Leaving the broken screen clears it, so one crash does not
    // follow you around the panel.
    if (prev.where !== this.props.where && this.state.err) this.setState({ err: null });
  }

  render() {
    const e = this.state.err;
    if (!e) return this.props.children;
    return (
      <div className="banner b-err" style={{ alignItems: "flex-start" }}>
        <span className="ic">!</span>
        <div style={{ minWidth: 0 }}>
          <b>This screen could not be drawn.</b> Everything else still works, and
          nothing about your configuration has changed.
          <pre className="crashmsg">{e.message}</pre>
          <button className="btn sm" style={{ marginTop: 10 }}
            onClick={() => this.setState({ err: null })}>Try again</button>
        </div>
      </div>
    );
  }
}
