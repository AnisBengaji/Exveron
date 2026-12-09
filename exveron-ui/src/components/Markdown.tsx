import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import rehypeSanitize from "rehype-sanitize";

/** Sanitized markdown — model output and finding text are untrusted, so raw HTML
 *  is stripped (rehype-sanitize). Fitting for a security tool's own UI. */
export default function Markdown({ children }: { children: string }) {
  return (
    <div className="prose-exv">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        rehypePlugins={[rehypeSanitize]}
        components={{
          a: (props) => <a {...props} target="_blank" rel="noopener noreferrer" />,
        }}
      >
        {children}
      </ReactMarkdown>
    </div>
  );
}
