# Laboratório didático de publicação

Execute a partir da raiz do repositório:

```powershell
python docs/ebook/lab/publisher.py --output docs/ebook/evidence/publisher-demo.json
python -m unittest discover -s docs/ebook/lab -v
```

Utiliza apenas a biblioteca padrão do Python. Sem rede, credenciais, bancos de dados de produção,
pagamentos ou publicação externa. Todos os arquivos de banco de dados são criados em diretórios
temporários isolados e removidos pelo respectivo contexto de diretório temporário.
A saída JSON explícita persiste no local solicitado.

Este é um modelo didático com perfil próprio `book-publisher-lab/v1`, NÃO uma
implementação dos tipos de protocolo (wire types) do Arkhe. Ele utiliza SHA-256, JSON determinístico e um
HMAC de fixture, não CBOR/BLAKE3, Ed25519, COSE, PQC ou assinatura pública do Arkhe.
Seu journal local não possui API de recuperação de owner-token, camada de multi-inquilino de produção,
qualificação de concorrência nem garantia de isolamento de hardware. O destino
é um segundo banco de dados local usado para demonstrar incerteza entre dois commits.

Não implante este código nem reutilize suas chaves de fixture. O livro explica como suas
lições se mapeiam aos contratos nativos inspecionados e onde esse mapeamento termina.
