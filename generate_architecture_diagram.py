import graphviz

def generate_architecture_diagram():
    dot = graphviz.Digraph(comment='LLM Attack Tree Architecture', graph_attr={'rankdir': 'LR', 'splines': 'ortho'})

    # Nodes for main components
    dot.node('UI', 'Streamlit App (app.py)', shape='box', style='filled', fillcolor='#ADD8E6') # Light Blue
    dot.node('LLM_Integration', 'LLM Integration (llm_integration.py)', shape='cylinder', style='filled', fillcolor='#FFD700') # Gold
    dot.node('Attack_Tree_Core', 'Attack Tree Core (attack_tree.py)', shape='component', style='filled', fillcolor='#90EE90') # Light Green
    dot.node('Visualization', 'Visualization (visualization.py)', shape='folder', style='filled', fillcolor='#DDA0DD') # Plum

    # Subgraph for Data Managers
    with dot.subgraph(name='cluster_data_managers') as c:
        c.attr(label='Data Managers', color='blue', style='dashed')
        c.node('CAPEC_Manager', 'CAPEC Manager (capec_manager.py)', shape='tab', style='filled', fillcolor='#FFB6C1') # Light Pink
        c.node('CVE_Manager', 'CVE Manager (cve_manager.py)', shape='tab', style='filled', fillcolor='#FFB6C1') # Light Pink

    # Nodes for Data Sources
    dot.node('CAPEC_Data', 'CAPEC Data (stix-capec.json)', shape='database', style='filled', fillcolor='#F0E68C') # Khaki
    dot.node('CVE_Data', 'CVE Data (cve_data/*.json)', shape='database', style='filled', fillcolor='#F0E68C') # Khaki

    # Edges (interactions/data flow)
    dot.edge('UI', 'LLM_Integration', label='User Input/Prompts')
    dot.edge('LLM_Integration', 'Attack_Tree_Core', label='LLM-generated Scenarios/Data')
    dot.edge('Attack_Tree_Core', 'Visualization', label='Attack Tree Data')
    dot.edge('Visualization', 'UI', label='Rendered Diagram')

    dot.edge('Attack_Tree_Core', 'CAPEC_Manager', label='Query CAPEC')
    dot.edge('Attack_Tree_Core', 'CVE_Manager', label='Query CVE')

    dot.edge('CAPEC_Manager', 'CAPEC_Data', label='Reads Data')
    dot.edge('CVE_Manager', 'CVE_Data', label='Reads Data')

    # Optional: Add direct interaction from LLM to data managers if applicable
    # dot.edge('LLM_Integration', 'CAPEC_Manager', label='Contextual Query')
    # dot.edge('LLM_Integration', 'CVE_Manager', label='Contextual Query')

    # Render the diagram
    dot.render('C:\CODING\Final_yr_Project\LLM_Attack_Tree\LLM_Attack_Tree_Architecture', view=False, format='pdf')
    print("Architecture diagram generated as LLM_Attack_Tree_Architecture.pdf")

if __name__ == "__main__":
    generate_architecture_diagram()
