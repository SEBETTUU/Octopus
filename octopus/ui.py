import os
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.markdown import Markdown
from rich.align import Align
from rich.text import Text
from InquirerPy import inquirer
from InquirerPy.base.control import Choice

from .core.engine import OctopusEngine

console = Console()
engine = OctopusEngine()

def mostrar_banner():
    os.system('clear' if os.name == 'posix' else 'cls')
    banner = """
    ██████╗  ██████╗████████╗ ██████╗ ██████╗ ██╗   ██╗███████╗
    ██╔═══██╗██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗██║   ██║██╔════╝
    ██║   ██║██║        ██║   ██║   ██║██████╔╝██║   ██║███████╗
    ██║   ██║██║        ██║   ██║   ██║██╔═══╝ ██║   ██║╚════██║
    ╚██████╔╝╚██████╗   ██║   ╚██████╔╝██║     ╚██████╔╝███████║
     ╚═════╝  ╚═════╝   ╚═╝    ╚═════╝ ╚═╝      ╚═════╝ ╚══════╝
    """
    console.print(Align.center(f"[bold cyan]{banner}[/bold cyan]"))
    console.print(Align.center("[bold magenta]O R G A N I S M O   A U T Ó N O M O   D E   C I B E R S E G U R I D A D[/bold magenta]"))
    console.print(Align.center("[italic]Una orden. Una investigación autónoma.[/italic]\n"))

def mostrar_estado():
    stats = engine.stats()
    table = Table(title="[bold cyan]Cerebro y Tentáculos[/bold cyan]", show_header=True, header_style="bold magenta")
    table.add_column("Tentáculo", style="cyan")
    table.add_column("Capacidad", style="green")
    table.add_column("Tareas", justify="right")
    table.add_column("Memoria", justify="center")

    for name, data in stats.get("tentacles", {}).items():
        table.add_row(
            name,
            ", ".join(data.get("capabilities", [])),
            str(data.get("completed", 0)),
            "✅" if data.get("memory_connected") else "❌"
        )
    
    console.print(table)
    console.print(f"[bold yellow]Mensajes en Sistema Nervioso:[/bold yellow] {stats['nervous_system']['messages']}")
    console.print(f"[bold yellow]Experiencias en Memoria:[/bold yellow] {stats['memory']['experiences']}\n")

def nueva_mision():
    console.print("\n[bold cyan]--- CONFIGURACIÓN DE NUEVA MISIÓN ---[/bold cyan]")
    objetivo = inquirer.text(message="¿Cuál es el objetivo de la investigación?").execute()
    target = inquirer.text(message="¿Cuál es el dominio o IP objetivo? (ej: freddyscan.com)").execute()
    
    if not objetivo or not target:
        console.print("[bold red]Misión cancelada. Faltan datos.[/bold red]")
        return

    with console.status("[bold cyan]El cerebro está razonando y planificando...", spinner="dots"):
        try:
            res = engine.run_ai_mission(objetivo, target=target, approved=True)
            
            # Extraer informe
            report = None
            if res.get("execution") and res["execution"].get("results"):
                for item in res["execution"]["results"]:
                    if item.get("kind") == "intelligence" and item.get("result", {}).get("report"):
                        report = item["result"]["report"]
                        break
            
            console.print("\n[bold green]✔ Misión completada con éxito.[/bold green]")
            
            if report:
                filename = f"informe_{target.replace('.', '_')}.md"
                with open(filename, "w", encoding="utf-8") as f:
                    f.write(report)
                
                console.print(Panel(Markdown(report), title=f"[bold green]Informe de Inteligencia - {target}[/bold green]", border_style="green"))
                console.print(f"[bold yellow]Informe guardado en:[/bold yellow] {filename}\n")
            else:
                console.print("[bold yellow]La misión terminó pero no se generó un informe de texto.[/bold yellow]")
                
        except Exception as e:
            console.print(f"[bold red]Error en la misión:[/bold red] {e}")

def laboratorios():
    lab = inquirer.select(
        message="Selecciona un laboratorio de entrenamiento:",
        choices=[
            Choice(value="adaptive", name="Exploración Adaptativa (Grafo)"),
            Choice(value="collaborate", name="Colaboración de los 8 Tentáculos"),
            Choice(value="autonomous", name="Ciclo Autónomo Completo"),
            Choice(value="back", name="Volver al menú principal"),
        ],
    ).execute()

    if lab == "back": return

    with console.status(f"[bold cyan]Ejecutando laboratorio {lab}...", spinner="bouncingBar"):
        if lab == "adaptive":
            res = engine.explore_adaptive_lab(max_steps=5)
        elif lab == "collaborate":
            res = engine.run_collaborative_lab()
        elif lab == "autonomous":
            res = engine.run_autonomous_lab(max_steps=5)
        
        console.print(f"\n[bold green]Laboratorio {lab} finalizado.[/bold green]")
        console.print(f"Estado: {res.get('status', 'Desconocido')}")
        console.print(f"Nodos descubiertos: {res.get('discovered_nodes', [])}\n")

def menu_principal():
    while True:
        mostrar_banner()
        mostrar_estado()
        
        opcion = inquirer.select(
            message="[bold magenta]Sala de Mando - Selecciona una acción:[/bold magenta]",
            choices=[
                Choice(value="mision", name="🎯 Lanzar Nueva Misión (IA Real)"),
                Choice(value="labs", name="🧪 Laboratorios de Entrenamiento"),
                Choice(value="stats", name="🧠 Refrescar Estado del Sistema"),
                Choice(value="salir", name="🚪 Apagar Octopus"),
            ],
        ).execute()

        if opcion == "mision":
            nueva_mision()
            inquirer.text(message="Pulsa Enter para continuar...").execute()
        elif opcion == "labs":
            laboratorios()
            inquirer.text(message="Pulsa Enter para continuar...").execute()
        elif opcion == "stats":
            continue # El bucle while lo recarga
        elif opcion == "salir":
            console.print("[bold cyan]Apagando OCTOPUS... Hasta la próxima misión.[/bold cyan]")
            break

if __name__ == "__main__":
    menu_principal()
