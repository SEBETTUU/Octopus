import sys
import argparse
import json
from .core.engine import OctopusEngine
from .ui import menu_principal

def print_json(data):
    print(json.dumps(data, indent=2, ensure_ascii=False))

def main():
    # Si no hay argumentos, lanzar la Sala de Mando
    if len(sys.argv) == 1:
        menu_principal()
        return

    # Si hay argumentos, usar el CLI tradicional
    parser = argparse.ArgumentParser(description="OCTOPUS - organismo digital modular")
    subparsers = parser.add_subparsers(dest="command", help="Comandos disponibles")

    subparsers.add_parser("stats", help="Muestra el estado del sistema")

    lab_parser = subparsers.add_parser("lab", help="Ejecuta laboratorios simulados")
    lab_parser.add_argument("tipo", choices=["explore", "adaptive", "learning", "collaborate", "autonomous"])
    lab_parser.add_argument("--max-steps", type=int, default=10)

    ai_parser = subparsers.add_parser("ai", help="Interactúa con la IA")
    ai_parser.add_argument("accion", choices=["status", "plan", "mission"])
    ai_parser.add_argument("--objetivo", default="")
    ai_parser.add_argument("--target", default="")
    ai_parser.add_argument("--approve", action="store_true")

    args = parser.parse_args()
    engine = OctopusEngine()

    if args.command == "stats":
        print_json(engine.stats())
    elif args.command == "lab":
        if args.tipo == "adaptive": res = engine.explore_adaptive_lab(max_steps=args.max_steps)
        elif args.tipo == "learning": res = engine.explore_learning_lab(max_steps=args.max_steps)
        elif args.tipo == "collaborate": res = engine.run_collaborative_lab()
        elif args.tipo == "autonomous": res = engine.run_autonomous_lab(max_steps=args.max_steps)
        print_json(res)
    elif args.command == "ai":
        if args.accion == "status": print_json(engine.ai_status())
        elif args.accion == "mission" and args.objetivo:
            res = engine.run_ai_mission(args.objetivo, target=args.target or "laboratorio-autorizado", approved=args.approve)
            print_json(res)

if __name__ == "__main__":
    main()
