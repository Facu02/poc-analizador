import { Component } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";

function normalizeMarkdownSource(source) {
  if (source == null) return "";
  const s = typeof source === "string" ? source : String(source);
  return s.replace(/\u0000/g, "");
}

class MarkdownErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      const plain = normalizeMarkdownSource(this.props.plainSource);
      return (
        <pre className="markdown-fallback">
          {plain || "Error al renderizar Markdown."}
        </pre>
      );
    }
    return this.props.children;
  }
}

function MarkdownBody({ source }) {
  return (
    <Markdown
      remarkPlugins={[remarkGfm]}
      className="markdown-inner"
      components={{
        a: ({ node: _n, children, ...props }) => (
          <a {...props} target="_blank" rel="noopener noreferrer">
            {children}
          </a>
        ),
      }}
    >
      {source}
    </Markdown>
  );
}

export function MarkdownAnswer({ source, emptyFallback }) {
  const text = normalizeMarkdownSource(source);
  if (!text.trim()) {
    return <p className="markdown-placeholder">{emptyFallback}</p>;
  }

  return (
    <MarkdownErrorBoundary plainSource={text}>
      <MarkdownBody source={text} />
    </MarkdownErrorBoundary>
  );
}
