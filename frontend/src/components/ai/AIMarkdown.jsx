import ReactMarkdown from 'react-markdown'

// Reasoning blocks some models emit are not part of the answer.
const stripReasoning = (text) => (text || '')
  .replace(/<(think|thinking|reasoning)>[\s\S]*?<\/\1>/gi, '')
  .replace(/<\/?(think|thinking|reasoning)>/gi, '')
  .trim()

const components = {
  h1: (props) => <h3 className="font-bold mt-3 mb-1" {...props} />,
  h2: (props) => <h3 className="font-bold mt-3 mb-1" {...props} />,
  h3: (props) => <h4 className="font-semibold mt-3 mb-1 text-sm" {...props} />,
  h4: (props) => <h4 className="font-semibold mt-2 mb-1 text-sm" {...props} />,
  p: (props) => <p className="text-sm leading-relaxed mb-1" {...props} />,
  ul: (props) => <ul className="ml-4 list-disc text-sm leading-relaxed" {...props} />,
  ol: (props) => <ol className="ml-4 list-decimal text-sm leading-relaxed" {...props} />,
  pre: (props) => <pre className="bg-black/30 rounded p-2 my-1 text-xs overflow-x-auto" {...props} />,
  code: (props) => <code className="text-xs break-words" {...props} />,
  // Model output is untrusted: links open in a new tab without a referrer.
  a: (props) => <a className="text-teal-500 underline" target="_blank" rel="noopener noreferrer" {...props} />,
}

/**
 * AIMarkdown renders model output as Markdown. react-markdown builds React
 * elements and does not render raw HTML, so model text cannot inject markup.
 */
export default function AIMarkdown({ text, className = '' }) {
  return (
    <div className={className}>
      <ReactMarkdown components={components}>{stripReasoning(text)}</ReactMarkdown>
    </div>
  )
}
