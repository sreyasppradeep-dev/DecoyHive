import { Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import Analysis from './pages/Analysis';
import Dashboard from './pages/Dashboard';
import Generator from './pages/Generator';
import Logs from './pages/Logs';
import Settings from './pages/Settings';

function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/analysis" element={<Analysis />} />
        <Route path="/generator" element={<Generator />} />
        <Route path="/logs" element={<Logs />} />
        <Route path="/settings" element={<Settings />} />
      </Routes>
    </Layout>
  );
}

export default App;
