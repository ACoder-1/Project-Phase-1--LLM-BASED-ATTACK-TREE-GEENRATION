from graphviz import Digraph

def create_attack_tree_workflow():
    dot = Digraph(comment='Cybersecurity Attack Tree Generator Workflow')
    dot.attr(rankdir='TB', size='12,16')
    dot.attr('node', shape='box', style='filled')
    
    # Layer 1: Input
    with dot.subgraph(name='cluster_0') as c:
        c.attr(label='USER INPUT LAYER', style='filled', color='lightblue')
        c.node('A1', 'Attack Goal\nDefinition')
        c.node('A2', 'LLM Provider\nSelection')
        c.node('A3', 'Configuration\nParameters')
    
    # Layer 2: LLM Integration
    with dot.subgraph(name='cluster_1') as c:
        c.attr(label='LLM INTEGRATION LAYER', style='filled', color='lightyellow')
        c.node('B1', 'OpenAI\nGPT-4', fillcolor='#90EE90')
        c.node('B2', 'Groq\nAPI', fillcolor='#90EE90')
        c.node('B3', 'Ollama\nLocal', fillcolor='#90EE90')
        c.node('B4', 'Prompt Engineering\nEngine', fillcolor='orange')
    
    # Layer 3: Processing
    with dot.subgraph(name='cluster_2') as c:
        c.attr(label='ATTACK TREE PROCESSING', style='filled', color='lightgreen')
        c.node('C1', 'Attack Vector\nGeneration')
        c.node('C2', 'Tree Structure\nBuilder')
        c.node('C3', 'Node\nClassification')
    
    # Layer 4: Enrichment
    with dot.subgraph(name='cluster_3') as c:
        c.attr(label='THREAT INTELLIGENCE ENRICHMENT', style='filled', color='plum')
        c.node('D1', 'CAPEC\nManager', fillcolor='#DDA0DD')
        c.node('D2', 'Fuzzy\nMatching', fillcolor='#DDA0DD')
        c.node('D3', 'CVE\nManager', fillcolor='#DDA0DD')
        c.node('D4', 'Vulnerability\nMapping', fillcolor='#DDA0DD')
        c.node('D5', 'CAPEC\nDatabase', shape='cylinder', fillcolor='#8B7D8B')
        c.node('D6', 'CVE\nDatabase', shape='cylinder', fillcolor='#8B7D8B')
    
    # Layer 5: Analysis
    with dot.subgraph(name='cluster_4') as c:
        c.attr(label='RISK ANALYSIS ENGINE', style='filled', color='wheat')
        c.node('E1', 'Difficulty\nAssessment')
        c.node('E2', 'Prerequisites\nEvaluation')
        c.node('E3', 'Impact\nAnalysis')
        c.node('E4', 'Detection\nDifficulty')
        c.node('E5', 'Risk Score\nCalculation', fillcolor='orange')
    
    # Layer 6: Output
    with dot.subgraph(name='cluster_5') as c:
        c.attr(label='OUTPUT GENERATION', style='filled', color='mistyrose')
        c.node('F1', 'Tree\nVisualization')
        c.node('F2', 'Attack Tree\nGraph')
        c.node('F3', 'Report\nGenerator')
        c.node('F4', 'Risk\nDashboard')
    
    # Layer 7: Frontend
    with dot.subgraph(name='cluster_6') as c:
        c.attr(label='STREAMLIT USER INTERFACE', style='filled', color='lightcyan')
        c.node('G1', 'Configuration\nPanel')
        c.node('G2', 'Results\nDisplay')
        c.node('G3', 'Interactive\nVisualization')
        c.node('G4', 'Export\nOptions')
    
    # Connections
    dot.edge('A1', 'B4')
    dot.edge('A2', 'B1')
    dot.edge('A2', 'B2')
    dot.edge('A2', 'B3')
    dot.edge('A3', 'C1')
    
    dot.edge('B1', 'B4')
    dot.edge('B2', 'B4')
    dot.edge('B3', 'B4')
    dot.edge('B4', 'C1')
    
    dot.edge('C1', 'C2')
    dot.edge('C2', 'C3')
    
    dot.edge('C3', 'D1')
    dot.edge('D1', 'D2')
    dot.edge('D2', 'D5')
    dot.edge('D5', 'D1', style='dashed')
    
    dot.edge('D1', 'D3')
    dot.edge('D3', 'D4')
    dot.edge('D4', 'D6')
    dot.edge('D6', 'D3', style='dashed')
    
    dot.edge('D3', 'E1')
    dot.edge('D3', 'E2')
    dot.edge('D3', 'E3')
    dot.edge('D3', 'E4')
    
    dot.edge('E1', 'E5')
    dot.edge('E2', 'E5')
    dot.edge('E3', 'E5')
    dot.edge('E4', 'E5')
    
    dot.edge('E5', 'F1')
    dot.edge('E5', 'F3')
    dot.edge('E5', 'F4')
    dot.edge('F1', 'F2')
    
    dot.edge('F2', 'G2')
    dot.edge('F3', 'G2')
    dot.edge('F4', 'G2')
    
    dot.edge('G1', 'A1')
    dot.edge('G2', 'G3')
    dot.edge('G2', 'G4')
    
    return dot

# Generate and save
diagram = create_attack_tree_workflow()
diagram.render('attack_tree_workflow', format='png', cleanup=True)