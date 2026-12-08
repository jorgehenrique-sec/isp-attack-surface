# Uso responsável

Esta ferramenta foi criada para **auditoria defensiva** da superfície de ataque de provedores de internet: encontrar exposição antes que um atacante encontre, e orientar a correção.

## Regras
- Rode apenas em ativos **próprios** ou com **autorização expressa** do proprietário. A CLI exige a confirmação `--authorized` justamente para isso.
- A ferramenta **não** tenta login, não testa credenciais, não explora vulnerabilidades e não extrai dados: apenas observa serviços expostos, certificados, headers e caminhos públicos conhecidos.
- A concorrência é limitada para não sobrecarregar o alvo auditado.
- Relatórios gerados contêm informações sensíveis do alvo: trate-os como confidenciais e compartilhe apenas com o proprietário.

Uso sem autorização pode violar a legislação aplicável (no Brasil, por exemplo, a Lei nº 12.737/2012) e é de responsabilidade exclusiva de quem executa.
