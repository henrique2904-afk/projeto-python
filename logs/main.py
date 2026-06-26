import re
from collections import Counter
from datetime import datetime
import os

def analisar_log(caminho_arquivo):
    """Lê o arquivo de log e extrai informações"""
    
    if not os.path.exists(caminho_arquivo):
        print(f"❌ Arquivo {caminho_arquivo} não encontrado!")
        return None
    
    with open(caminho_arquivo, 'r', encoding='utf-8') as arquivo:
        linhas = arquivo.readlines()
    
    # Estruturas para armazenar os dados
    ips = []
    status = []
    endpoints = []
    metodos = []
    tentativas_falhas = {}
    
    # Padrão regex para logs Apache
    padrao = r'(\d+\.\d+\.\d+\.\d+) - - \[(.*?)\] "(.*?) (.*?) HTTP/1.\d" (\d{3})'
    
    for linha in linhas:
        match = re.search(padrao, linha)
        if match:
            ip = match.group(1)
            data = match.group(2)
            metodo = match.group(3)
            endpoint = match.group(4)
            status_code = match.group(5)
            
            ips.append(ip)
            status.append(status_code)
            endpoints.append(endpoint)
            metodos.append(metodo)
            
            # Detecta tentativas de login falhas
            if metodo == "POST" and endpoint == "/login" and status_code == "401":
                tentativas_falhas[ip] = tentativas_falhas.get(ip, 0) + 1
    
    return {
        "ips": ips,
        "status": status,
        "endpoints": endpoints,
        "metodos": metodos,
        "tentativas_falhas": tentativas_falhas,
        "total_linhas": len(linhas)
    }

def gerar_relatorio(dados, arquivo_saida="relatorios/relatorio.txt"):
    """Gera um relatório em texto com as análises"""
    
    if dados is None:
        return
    
    os.makedirs("relatorios", exist_ok=True)
    
    with open(arquivo_saida, 'w', encoding='utf-8') as f:
        f.write("=" * 60 + "\n")
        f.write("📊 RELATÓRIO DO DETETIVE DE LOGS\n")
        f.write("=" * 60 + "\n\n")
        
        f.write(f"📌 Total de linhas analisadas: {dados['total_linhas']}\n\n")
        
        # IPs mais frequentes
        f.write("🔍 TOP 5 IPs MAIS FREQUENTES\n")
        f.write("-" * 40 + "\n")
        ip_contagem = Counter(dados['ips']).most_common(5)
        for ip, count in ip_contagem:
            f.write(f"   {ip}: {count} requisições\n")
        f.write("\n")
        
        # Status HTTP
        f.write("📌 STATUS HTTP\n")
        f.write("-" * 40 + "\n")
        status_contagem = Counter(dados['status'])
        for status, count in status_contagem.items():
            descricao = {
                "200": "✅ OK",
                "401": "🔐 Não autorizado",
                "403": "🚫 Proibido",
                "404": "❌ Não encontrado"
            }.get(status, status)
            f.write(f"   {descricao}: {count} ocorrências\n")
        f.write("\n")
        
        # Tentativas de login falhas (ALERTA!)
        f.write("🚨 ALERTAS DE SEGURANÇA\n")
        f.write("-" * 40 + "\n")
        if dados['tentativas_falhas']:
            for ip, count in dados['tentativas_falhas'].items():
                if count >= 3:
                    f.write(f"   🔴 IP {ip} fez {count} tentativas de login falhas! (possível ataque)\n")
                else:
                    f.write(f"   🟡 IP {ip} fez {count} tentativas de login falhas\n")
        else:
            f.write("   ✅ Nenhuma tentativa de login falha detectada\n")
        f.write("\n")
        
        # Métodos HTTP
        f.write("📌 MÉTODOS HTTP UTILIZADOS\n")
        f.write("-" * 40 + "\n")
        for metodo, count in Counter(dados['metodos']).items():
            f.write(f"   {metodo}: {count} vezes\n")
        
        f.write("\n" + "=" * 60 + "\n")
        f.write("📅 Relatório gerado em: " + datetime.now().strftime("%d/%m/%Y %H:%M") + "\n")
    
    print(f"✅ Relatório gerado com sucesso em: {arquivo_saida}")

def main():
    print("\n" + "=" * 50)
    print("🕵️ DETETIVE DE LOGS")
    print("=" * 50 + "\n")
    
    # Verifica se o arquivo de log existe
    caminho = "logs/exemplo.log"
    dados = analisar_log(caminho)
    
    if dados:
        # Mostra um resumo no terminal
        print(f"📊 Resumo da análise:")
        print(f"   - Total de requisições: {dados['total_linhas']}")
        print(f"   - IPs únicos: {len(set(dados['ips']))}")
        print(f"   - Tentativas de login falhas: {sum(dados['tentativas_falhas'].values())}\n")
        
        # Gera o relatório
        gerar_relatorio(dados)
        
        # Pergunta se quer ver o relatório
        ver = input("Deseja abrir o relatório agora? (s/n): ").lower()
        if ver == 's':
            os.system("cat relatorios/relatorio.txt")  # Linux/Mac
            # os.system("type relatorios/relatorio.txt")  # Windows
        
        print("\n✨ Pronto! O relatório foi salvo na pasta 'relatorios'.")
    else:
        print("❌ Não foi possível analisar o arquivo de log.")

if __name__ == "__main__":
    main()