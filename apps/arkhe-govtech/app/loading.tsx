export default function Loading() {
  return (
    <div className="gov-content">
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
        <p className="gov-eyebrow" style={{ marginBottom: 8 }}>
          ARKHE GOVTECH
        </p>
        <h2>Preparando operações públicas</h2>
        <p>
          Estamos consultando os processos verificáveis e as trilhas de auditoria do ambiente
          local.
        </p>
      </section>
    </div>
  );
}
