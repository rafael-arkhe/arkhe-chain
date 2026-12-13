export default function Loading() {
  return (
    <section
      className="panel status-page"
      role="status"
      aria-live="polite"
      aria-busy="true"
    >
      <span
        className="spinner"
        style={{ display: 'inline-block', marginBottom: 20 }}
        aria-hidden="true"
      />
      <p className="ent-eyebrow" style={{ marginBottom: 8 }}>
        ARKHE ENTERPRISE
      </p>
      <h2>Preparando o portal corporativo</h2>
      <p>
        Estamos consultando as evidências, personas e parâmetros de conformidade do seu ambiente
        local.
      </p>
    </section>
  );
}
