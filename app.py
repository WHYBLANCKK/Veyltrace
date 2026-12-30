"""Run the same Veyltrace workspace as the installed command."""
from backend.__main__ import main


if __name__ == "__main__":
    main()
else:
    # Keep the conventional ASGI entry point for local integrations.
    from backend.api.app import create_app

    app = create_app()
