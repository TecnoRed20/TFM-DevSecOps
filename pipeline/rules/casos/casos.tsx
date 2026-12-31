// Casos de las reglas propias para TypeScript y React. `espera:` marca la línea siguiente.
import { exec } from 'node:child_process';
import DOMPurify from 'dompurify';

export function ruta(req: { query: { host: string } }) {
  // espera: tfm-node-exec-request
  exec(`ping ${req.query.host}`);
  exec('uptime');
}

export function Vista({ texto }: { texto: string }) {
  return (
    <section>
      {/* espera: tfm-react-html-sin-sanear */}
      <p dangerouslySetInnerHTML={{ __html: texto }} />
      <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(texto) }} />
    </section>
  );
}
