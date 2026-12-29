# FakeID

Ambiente local para testar cadastros e recebimento de e-mails com dados sintéticos. Gere um perfil, copie o endereço `@example.test` e confira a mensagem no painel sem depender de um provedor externo.

## Recursos

- Geração individual e em lote com histórico de compras fictício e exportação CSV ou JSON.
- Caixa de entrada com busca, marcação de leitura, arquivo e lixeira.
- Administração de usuários, registro de atividades e temas claro e escuro.

Os campos de CPF e cartão usam os prefixos `TEST-` e `TEST-CARD-`. São marcadores fictícios e não servem para testar a validade matemática de documentos ou pagamentos.

## Arquitetura

| Componente | Função |
| --- | --- |
| `public/` (PHP) | Painel, sessões, permissões e auditoria. Consulta a API via cURL. |
| `api.py` (Flask) | Geração de perfis e operações da caixa de entrada na porta 5001. |
| `api.py` (aiosmtpd) | Recepção SMTP na porta 1025. Armazena apenas mensagens para `@example.test`. |
| `testar_smtp_fakeid.py` | Envio de uma mensagem de demonstração ao servidor local. |

## Instalação e execução

Ambiente testado com Python 3.12 e PHP 8.2 CLI com `curl`, `mbstring` e `pdo_sqlite`. Confira as extensões com `php -m`. No XAMPP, se o PHP estiver fora do PATH, substitua `php` por `C:\xampp\php\php.exe`.

Abra dois terminais na raiz do projeto. No primeiro, instale as dependências e inicie a API e o SMTP.

**Windows (PowerShell)**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe api.py
```

**Linux ou macOS**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python api.py
```

Confira se [o status da API](http://127.0.0.1:5001/status) indica `online`. No segundo terminal, inicie o painel.

```sh
php -S 127.0.0.1:8000 -t public
```

Mantenha os dois processos ativos. Para encerrar, use Ctrl+C em cada terminal.

## Primeiro acesso e bancos

1. Abra [Criar usuário](http://127.0.0.1:8000/criar_usuario.php) no próprio computador. Informe nome, usuário de 3 a 30 caracteres e senha exclusiva de pelo menos 8 caracteres.
2. A primeira conta recebe o perfil de administrador. O cadastro inicial é desativado assim que existe uma conta.
3. [Entre no painel](http://127.0.0.1:8000/login.php). Use a seção de usuários para cadastrar outras contas.

O SQLite cria os arquivos na raiz do projeto, que precisa permitir escrita. Não é necessário importar SQL.

| Arquivo | Quando é criado |
| --- | --- |
| `fakeid_mail.sqlite3` | Ao iniciar `api.py` |
| `users.sqlite` | Ao abrir o cadastro inicial ou consultar usuários |
| `audit.sqlite` | Na primeira atividade registrada, como gerar uma identidade, ou ao consultar a auditoria |

## Teste de integração

Gere uma identidade individual e copie seu endereço. Em outro terminal na raiz, substitua o exemplo pelo endereço copiado.

```sh
python testar_smtp_fakeid.py demo@example.test
```

Em sistemas que usam `python3`, ajuste o comando. Abra a caixa de entrada da mesma identidade e procure **Confirmação de cadastro**. Se a mensagem não aparecer, confira o destinatário e a porta 1025.

## Segurança e escopo

Use apenas dados fictícios em uma máquina confiável. Sirva exclusivamente a pasta `public/` e mantenha o projeto fora de diretórios publicados por outros servidores, como `htdocs`.

O painel usa hashes de senha, consultas parametrizadas e tokens CSRF nos formulários de cadastro, login e ações do painel. A API e o SMTP locais não exigem autenticação nem usam TLS. Outros processos locais podem acessar as mensagens. Não exponha as portas à rede nem use esta configuração em produção.

O arquivo `.gitignore` exclui bancos, ambientes virtuais, logs e arquivos de configuração local. Revise os arquivos selecionados antes de cada commit.


## Desenvolvimento com inteligência artificial

O FakeID foi desenvolvido como um projeto acadêmico e de portfólio, com o objetivo de facilitar testes de software sem utilizar dados pessoais reais.

Durante o desenvolvimento, utilizei ChatGPT e Codex como ferramentas de apoio para:

- Planejamento da arquitetura do sistema.
- Desenvolvimento e integração entre PHP e Python.
- Criação e aprimoramento da interface.
- Implementação de autenticação e controle de usuários.
- Identificação e correção de erros.
- Testes funcionais e revisão de segurança.

Minha participação envolveu a definição dos requisitos, decisões sobre funcionalidades, validação das implementações e execução de testes no ambiente local.

## Demonstração do sistema

### Dashboard
![Dashboard](screenshots/Dashborad.PNG)

### Tela de login
![Login](screenshots/Login.PNG)

### Geração individual de dados sintéticos
![Individual](screenshots/Individual.PNG)

### Geração de dados em massa
![Geração em massa](screenshots/Massa.png)

### Simulação e gerenciamento de mensagens
![Mensagens](screenshots/Mensagens.PNG)

### Tema escuro
![Tema escuro](screenshots/Tema-Escuro.PNG)

## Autor

**Gabriel Krutsch da Silva**

Estudante de Engenharia de Software e profissional de Tecnologia da Informação.

Projeto desenvolvido com apoio de inteligência artificial, destinado exclusivamente a ambientes locais de desenvolvimento e testes.

